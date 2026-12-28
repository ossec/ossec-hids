/* Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "shared.h"
#include "read-agents.h"
#include "os_net/os_net.h"

#ifndef WIN32
static int _do_print_attrs_syscheck(const char *prev_attrs, const char *attrs, int csv_output, cJSON *json_output,
                                    int is_win, int number_of_changes) __attribute__((nonnull(2)));
static int _do_print_file_syscheck(FILE *fp, const char *fname, int update_counter,
                                   int csv_output, cJSON *json_output) __attribute__((nonnull(1)));
static int _do_print_syscheck(FILE *fp, int all_files, int csv_output, cJSON *json_output) __attribute__((nonnull(1)));
static int _do_get_rootcheckscan(FILE *fp) __attribute__((nonnull));
static int _do_print_rootcheck(FILE *fp, int resolved, time_t time_last_scan,
                               int csv_output, cJSON *json_output, int show_last) __attribute__((nonnull(1)));

#endif /* !WIN32*/

static int _get_time_rkscan(const char *agent_name, const char *agent_ip, agent_info *agt_info) __attribute__((nonnull(2, 3)));
static char *_get_agent_keepalive(const char *agent_name, const char *agent_ip) __attribute__((nonnull(2)));
static int _get_agent_os(const char *agent_name, const char *agent_ip, agent_info *agt_info) __attribute__((nonnull(2, 3)));


/* Free the agent list in memory */
void free_agents(char **agent_list)
{
    int i;
    if (!agent_list) {
        return;
    }

    for (i = 0;; i++) {
        if (agent_list[i] == NULL) {
            break;
        }

        free(agent_list[i]);
        agent_list[i] = NULL;
    }

    free(agent_list);
    agent_list = NULL;
}

#ifndef WIN32

/* Print syscheck attributes */
#define sk_strchr(x,y,z) z = strchr(x, y); if(z == NULL) return(0); else { *z = '\0'; z++; }

static int _do_print_attrs_syscheck(const char *prev_attrs, const char *attrs, __attribute__((unused)) int csv_output,
                                    cJSON *json_output, int is_win, int number_of_changes)
{
    const char *p_size, *size;
    char *p_perm, *p_uid, *p_gid, *p_md5, *p_sha1;
    char *perm, *uid, *gid, *md5, *sha1;
    char *sha1_end = NULL, *p_sha1_end = NULL;
    char perm_str[36];


    /* A deleted file has no attributes */
    if (strcmp(attrs, "-1") == 0) {
        if (json_output)
            cJSON_AddStringToObject(json_output, "event", "deleted");
        else
            printf("File deleted.\n");
        return (0);
    }

    /* Set each value */
    size = attrs;
    sk_strchr(size, ':', perm);
    sk_strchr(perm, ':', uid);
    sk_strchr(uid, ':', gid);
    sk_strchr(gid, ':', md5);
    sk_strchr(md5, ':', sha1);

    p_size = size;
    p_perm = perm;
    p_uid = uid;
    p_gid = gid;
    p_md5 = md5;
    p_sha1 = sha1;

    if (prev_attrs && (strcmp(prev_attrs, "-1") == 0)) {
        if (json_output)
            cJSON_AddStringToObject(json_output, "event", "restored");
        else
            printf("File restored. ");
    } else if (prev_attrs) {
        if (json_output)
            cJSON_AddStringToObject(json_output, "event", "modified");
        else
            printf("File changed. ");

        p_size = prev_attrs;
        sk_strchr(p_size, ':', p_perm);
        sk_strchr(p_perm, ':', p_uid);
        sk_strchr(p_uid, ':', p_gid);
        sk_strchr(p_gid, ':', p_md5);
        sk_strchr(p_md5, ':', p_sha1);
    } else {
        if (json_output)
            cJSON_AddStringToObject(json_output, "event", "added");
        else
            printf("File added to the database. ");
    }

    /* The sum continues past sha1 (sha256, Windows attrs/ACL, extended
     * mtime/inode/uname/gname). Cut sha1 at its own field so those do not
     * show up, or compare, as a sha1 change. Restored below. */
    sha1_end = strchr(sha1, ':');
    if (sha1_end) {
        *sha1_end = '\0';
    }
    if (p_sha1 != sha1) {
        p_sha1_end = strchr(p_sha1, ':');
        if (p_sha1_end) {
            *p_sha1_end = '\0';
        }
    }

    if (!json_output) {
        /* Fix number of changes */
        if (prev_attrs && !number_of_changes) {
            number_of_changes = 1;
        }

        if (number_of_changes) {
            switch (number_of_changes) {
                case 1:
                    printf("- 1st time modified.\n");
                    break;
                case 2:
                    printf("- 2nd time modified.\n");
                    break;
                case 3:
                    printf("- 3rd time modified.\n");
                    break;
                default:
                    printf("- Being ignored (3 or more changes).\n");
                    break;
            }
        } else {
            printf("\n");
        }
    }

    perm_str[35] = '\0';
    snprintf(perm_str, 35, "%9.9s", agent_file_perm(perm));

    if (json_output) {
        cJSON_AddStringToObject(json_output, "size", size);
	// Legacy
        //cJSON_AddNumberToObject(json_output, "mode", is_win ? 0 : perm_int);
        cJSON_AddStringToObject(json_output, "perm", is_win ? "" : perm_str);
        cJSON_AddStringToObject(json_output, "uid", is_win ? "" : uid);
        cJSON_AddStringToObject(json_output, "gid", is_win ? "" : gid);
        cJSON_AddStringToObject(json_output, "md5", md5);
        cJSON_AddStringToObject(json_output, "sha1", sha1);

    } else{
        printf("Integrity checking values:\n");
        printf("   Size:%s%s\n", (strcmp(size, p_size) == 0) ? " " : " >", size);
        if (!is_win) {
            printf("   Perm:%s%s\n", (strcmp(perm, p_perm) == 0) ? " " : " >", perm_str);
            printf("   Uid: %s%s\n", (strcmp(uid, p_uid) == 0) ? " " : " >", uid);
            printf("   Gid: %s%s\n", (strcmp(gid, p_gid) == 0) ? " " : " >", gid);
        }
        printf("   Md5: %s%s\n", (strcmp(md5, p_md5) == 0) ? " " : " >", md5);
        printf("   Sha1:%s%s\n", (strcmp(sha1, p_sha1) == 0) ? " " : " >", sha1);
    }

    /* Fix entries */
    if (sha1_end) {
        *sha1_end = ':';
    }
    if (p_sha1_end) {
        *p_sha1_end = ':';
    }
    perm[-1] = ':';
    uid[-1] = ':';
    gid[-1] = ':';
    md5[-1] = ':';
    sha1[-1] = ':';

    return (0);
}

/* "!+++" is the new-file marker (#1831). analysisd retires a row by
 * writing '#' over the first byte, so the history line is "#+++".
 * Checksums never start with '+', so this does not match a 3-character
 * counter (!++, !!+, !!!, !!?). */
static int syscheck_is_new_marker(const char *buf)
{
    return ((buf[0] == '!' || buf[0] == '#') &&
            strncmp(buf + 1, "+++", 3) == 0);
}

/* Print information about a specific file */
static int _do_print_file_syscheck(FILE *fp, const char *fname, int update_counter,
                                   int csv_output, cJSON *json_output)
{
    int f_found = 0;
    struct tm *tm_time;
    char read_day[24 + 1];
    char buf[OS_MAXSTR + 1];
    OSMatch reg;
    OSStore *files_list = NULL;
    fpos_t init_pos;
    cJSON *json_entry = NULL, *json_attrs = NULL;

    buf[OS_MAXSTR] = '\0';
    read_day[24] = '\0';

    /* If the compilation failed, we don't need to free anything */
    if (!OSMatch_Compile(fname, &reg, 0)) {
        if (!(csv_output || json_output))
            printf("\n** ERROR: Invalid file name: '%s'\n", fname);
        return (0);
    }

    /* Create list with files */
    files_list = OSStore_Create();
    if (!files_list) {
        OSMatch_FreePattern(&reg);
        goto cleanup;
    }

    /* Get initial position */
    if (fgetpos(fp, &init_pos) != 0) {
        if (!(csv_output || json_output))
            printf("\n** ERROR: fgetpos failed.\n");
        goto cleanup;
    }

    while (fgets(buf, OS_MAXSTR, fp) != NULL) {
        if (buf[0] == '!' || buf[0] == '#' || buf[0] == '+') {
            int number_changes = 0;
            time_t change_time = 0;
            char *changed_file_name;
            char *changed_attrs;
            char *prev_attrs;

            if (strlen(buf) < 16) {
                fgetpos(fp, &init_pos);
                continue;
            }

            /* Remove newline */
            buf[strlen(buf) - 1] = '\0';

            /* With update counter, we only modify the last entry */
            if (update_counter && buf[0] == '#') {
                fgetpos(fp, &init_pos);
                continue;
            }

            /* Prefix: "!+++" / "#+++" is 4 chars; otherwise 3. */
            if (syscheck_is_new_marker(buf)) {
                number_changes = 1;
                changed_attrs = buf + 4;
            } else {
                if (buf[1] == '!') {
                    number_changes = 2;
                    if (buf[2] == '!') {
                        number_changes = 3;
                    } else if (buf[2] == '?') {
                        number_changes = 4;
                    }
                }
                changed_attrs = buf + 3;
            }

            changed_file_name = strchr(changed_attrs, '!');
            if (!changed_file_name) {
                fgetpos(fp, &init_pos);
                continue;
            }

            /* Get time of change */
            changed_file_name[-1] = '\0';
            changed_file_name++;
            change_time = (time_t)atoi(changed_file_name);

            changed_file_name = strchr(changed_file_name, ' ');
            if (!changed_file_name) {
                if (!(csv_output || json_output))
                    printf("\n** ERROR: Invalid line: '%s'.\n", buf);
                goto cleanup;
            }
            changed_file_name++;

            /* Check if the name should be printed */
            if (!OSMatch_Execute(changed_file_name, strlen(changed_file_name),
                                 &reg)) {
                fgetpos(fp, &init_pos);
                continue;
            }

            f_found = 1;

            /* Reset the values */
            if (update_counter) {
                const char *prefix = (update_counter == 2) ? "!!?" : "!++";
                int write_ok = 0;
                struct stat before_st;
                int have_before_st = (fstat(fileno(fp), &before_st) == 0);

                /* A 3-byte overwrite of "!+++" would leave the extra '+'
                 * in the checksum ("!!?+..."). Rewrite the prefix and keep
                 * the rest of the line; the old newline stays as a blank
                 * line so the next record does not move. */
                if (syscheck_is_new_marker(buf)) {
                    char line[OS_MAXSTR + 1];
                    size_t len = 0;

                    if (fsetpos(fp, &init_pos) == 0 &&
                            fgets(line, OS_MAXSTR, fp) != NULL) {
                        len = strlen(line);
                    }
                    if (len >= 5 &&
                            syscheck_is_new_marker(line) &&
                            line[len - 1] == '\n' &&
                            fsetpos(fp, &init_pos) == 0 &&
                            fprintf(fp, "%s%s", prefix, line + 4) > 0) {
                        write_ok = 1;
                    }
                } else if (fsetpos(fp, &init_pos) == 0 &&
                           fprintf(fp, "%s", prefix) > 0) {
                    write_ok = 1;
                }

                if (write_ok && fflush(fp) != 0) {
                    write_ok = 0;
                }

                /* Ensure mtime advances even when -z/-Z runs inside the same
                 * coarse kernel timestamp tick as analysisd's write, so
                 * DB_CheckReplaced() reloads the in-memory index immediately. */
#if defined(__linux__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
                if (write_ok && have_before_st) {
                    struct stat after_st;
                    if (fstat(fileno(fp), &after_st) == 0 &&
                            after_st.st_mtim.tv_sec == before_st.st_mtim.tv_sec &&
                            after_st.st_mtim.tv_nsec == before_st.st_mtim.tv_nsec) {
                        struct timespec ts[2];
                        ts[0].tv_sec = 0;
                        ts[0].tv_nsec = UTIME_OMIT;
                        ts[1] = after_st.st_mtim;
                        if (ts[1].tv_nsec < 999999999L) {
                            ts[1].tv_nsec++;
                        } else {
                            ts[1].tv_sec++;
                            ts[1].tv_nsec = 0;
                        }
                        (void)futimens(fileno(fp), ts);
                    }
                }
#else
                (void)have_before_st;
#endif

                if (!write_ok) {
                    if (!(csv_output || json_output))
                        printf("\n** ERROR: unable to update counter.\n");
                    goto cleanup;
                }

                if (!(csv_output || json_output))
                    printf("\n**Counter updated for file '%s'\n\n",
                           changed_file_name);
                goto cleanup;
            }

            tm_time = localtime(&change_time);
            strftime(read_day, 23, "%Y %h %d %T", tm_time);

            if (json_output) {
                json_entry = cJSON_CreateObject();
                json_attrs = cJSON_CreateObject();

                cJSON_AddStringToObject(json_entry, "readDay", read_day);
                cJSON_AddStringToObject(json_entry, "file", changed_file_name);
                cJSON_AddNumberToObject(json_entry, "changes", number_changes);

            } else if (csv_output)
                printf("%s,%s,%d\n", read_day, changed_file_name,
                       number_changes);
            else
                printf("\n%s,%d - %s\n", read_day, number_changes,
                       changed_file_name);

            prev_attrs = (char *) OSStore_Get(files_list, changed_file_name);

            if (prev_attrs) {
                char *new_attrs;
                os_strdup(changed_attrs, new_attrs);
                _do_print_attrs_syscheck(prev_attrs, changed_attrs,
                                         csv_output, json_attrs,
                                         changed_file_name[0] == '/' ? 0 : 1,
                                         number_changes);

                free(files_list->cur_node->data);
                files_list->cur_node->data = new_attrs;
            } else {
                char *new_attrs;

                os_strdup(changed_attrs, new_attrs);
                OSStore_Put(files_list, changed_file_name, new_attrs);
                _do_print_attrs_syscheck(NULL,
                                         changed_attrs, csv_output, json_attrs,
                                         changed_file_name[0] == '/' ? 0 : 1,
                                         number_changes);
            }

            if (json_output) {
                cJSON_AddItemToObject(json_entry, "attrs", json_attrs);
                cJSON_AddItemToArray(json_output, json_entry);
            }

            fgetpos(fp, &init_pos);
        }
    }

    if (!f_found) {
        printf("\n** No entries found.\n");
    }

cleanup:
    OSMatch_FreePattern(&reg);
    if (files_list) {
        OSStore_Free(files_list);
    }

    return (0);
}

/* Print syscheck db (of modified files) */
static int _do_print_syscheck(FILE *fp, __attribute__((unused)) int all_files, int csv_output, cJSON *json_output)
{
    int f_found = 0;
    struct tm *tm_time;

    char read_day[24 + 1];
    char saved_read_day[24 + 1];
    char buf[OS_MAXSTR + 1];

    buf[OS_MAXSTR] = '\0';
    read_day[24] = '\0';
    saved_read_day[0] = '\0';
    saved_read_day[24] = '\0';

    while (fgets(buf, OS_MAXSTR, fp) != NULL) {
        if (buf[0] == '!' || buf[0] == '#') {
            int number_changes = 0;
            time_t change_time = 0;
            char *changed_file_name;

            if (strlen(buf) < 16) {
                continue;
            }

            /* Remove newline */
            buf[strlen(buf) - 1] = '\0';

            /* Prefix: "!+++" / "#+++" is 4 chars; otherwise 3. */
            {
                char *sum_start;

                if (syscheck_is_new_marker(buf)) {
                    number_changes = 1;
                    sum_start = buf + 4;
                } else {
                    if (buf[1] == '!') {
                        number_changes = 2;
                        if (buf[2] == '!') {
                            number_changes = 3;
                        } else if (buf[2] == '?') {
                            number_changes = 4;
                        }
                    }
                    sum_start = buf + 3;
                }

                changed_file_name = strchr(sum_start, '!');
            }
            if (!changed_file_name) {
                continue;
            }

            f_found = 1;

            /* Get time of change */
            changed_file_name++;
            change_time = atoi(changed_file_name);

            changed_file_name = strchr(changed_file_name, ' ');
            if (!changed_file_name) {
                if (!(csv_output || json_output))
                    printf("\n** ERROR: Invalid line: '%s'.\n", buf);
                return (-1);
            }
            changed_file_name++;

            tm_time = localtime(&change_time);
            strftime(read_day, 23, "%Y %h %d", tm_time);
            if (strcmp(read_day, saved_read_day) != 0) {
                if (!(csv_output || json_output)) {
                    printf("\nChanges for %s:\n", read_day);
                }
                strncpy(saved_read_day, read_day, 23);
            }
            strftime(read_day, 23, "%Y %h %d %T", tm_time);

            if (json_output) {
                cJSON *entry = cJSON_CreateObject();
                cJSON_AddStringToObject(entry, "readDay", read_day);
                cJSON_AddStringToObject(entry, "file", changed_file_name);
                cJSON_AddNumberToObject(entry, "changes", number_changes);
                cJSON_AddItemToArray(json_output, entry);
            } else if (csv_output)
                printf("%s,%s,%d\n", read_day, changed_file_name,
                       number_changes);
            else
                printf("%s,%d - %s\n", read_day, number_changes,
                       changed_file_name);
        }
    }

    if (!(f_found || csv_output || json_output)) {
        printf("\n** No entries found.\n");
    }

    return (0);
}

/* Print syscheck db (of modified files) */
int print_syscheck(const char *sk_name, const char *sk_ip, const char *fname,
                   int print_registry, int all_files, int csv_output,
                   cJSON *json_output, int update_counter)
{
    FILE *fp;
    char tmp_file[513];

    tmp_file[512] = '\0';

    if (sk_name == NULL) {
        /* Print database */
        snprintf(tmp_file, 512, "%s/syscheck",
                 SYSCHECK_DIR);

        fp = fopen(tmp_file, "r+");
    }

    else if (sk_ip == NULL) {
        /* Print database */
        snprintf(tmp_file, 512, "%s/%s->syscheck", SYSCHECK_DIR, sk_name);

        fp = fopen(tmp_file, "r+");
    }

    else if (!print_registry) {
        /* Print database */
        snprintf(tmp_file, 512, "%s/(%s) %s->syscheck",
                 SYSCHECK_DIR,
                 sk_name,
                 sk_ip);

        fp = fopen(tmp_file, "r+");
    }

    else {
        /* Print database for the Windows registry */
        snprintf(tmp_file, 512, "%s/(%s) %s->syscheck-registry",
                 SYSCHECK_DIR,
                 sk_name,
                 sk_ip);

        fp = fopen(tmp_file, "r+");
    }

    if (fp) {
        if (!fname) {
            _do_print_syscheck(fp, all_files, csv_output, json_output);
        } else {
            _do_print_file_syscheck(fp, fname, update_counter, csv_output, json_output);
        }
        fclose(fp);
    }

    return (0);
}

static int _do_get_rootcheckscan(FILE *fp)
{
    char *tmp_str;
    char buf[OS_MAXSTR + 1];

    while (fgets(buf, OS_MAXSTR, fp) != NULL) {
        tmp_str = strstr(buf, "Starting rootcheck scan");
        if (tmp_str) {
            time_t s_time = 0;
            tmp_str = buf + 1;

            s_time = (time_t)atoi(tmp_str);

            return ((int)s_time);
        }
    }

    return ((int)time(NULL));
}

/* Print syscheck db (of modified files) */
static int _do_print_rootcheck(FILE *fp, int resolved, time_t time_last_scan,
                               int csv_output, cJSON *json_output, int show_last)
{
    int i = 0;
    int f_found = 0;

    /* Time from the message */
    time_t s_time = 0;
    time_t i_time = 0;
    struct tm *tm_time;

    char old_day[24 + 1];
    char read_day[24 + 1];
    char buf[OS_MAXSTR + 1];
    char *tmp_str;

    const char *(ig_events[]) = {"Starting rootcheck scan",
                                 "Ending rootcheck scan",
                                 "Starting syscheck scan",
                                 "Ending syscheck scan",
                                 NULL
                                };

    const char *(ns_events[]) = {"Application Found:",
                                 "Windows Audit:",
                                 "Windows Malware:",
                                 NULL
                                };

    buf[OS_MAXSTR] = '\0';
    old_day[24] = '\0';
    read_day[24] = '\0';

    fseek(fp, 0, SEEK_SET);

    if (!(csv_output || json_output)) {
        if (show_last) {
            tm_time = localtime(&time_last_scan);
            strftime(read_day, 23, "%Y %h %d %T", tm_time);

            printf("\nLast scan: %s\n\n", read_day);
        } else if (resolved) {
            printf("\nResolved events: \n\n");
        } else {
            printf("\nOutstanding events: \n\n");
        }
    }

    while (fgets(buf, OS_MAXSTR, fp) != NULL) {
        /* Remove first ! */
        tmp_str = buf + 1;
        s_time = (time_t)atoi(tmp_str);

        /* Remove newline */
        tmp_str = strchr(buf, '\n');
        if (tmp_str) {
            *tmp_str = '\0';
        }

        /* Get initial time */
        tmp_str = strchr(buf + 1, '!');
        if (!tmp_str) {
            continue;
        }
        tmp_str++;

        i_time = (time_t)atoi(tmp_str);

        /* Get the actual message */
        tmp_str = strchr(tmp_str, ' ');
        if (!tmp_str) {
            continue;
        }
        tmp_str++;

        /* Check for resolved */
        if (time_last_scan > (s_time + 86400)) {
            if (!resolved) {
                continue;
            }
        } else {
            if (resolved) {
                continue;
            }
        }

        /* Check events to ignore */
        i = 0;
        while (ig_events[i]) {
            if (strncmp(tmp_str, ig_events[i], strlen(ig_events[i]) - 1) == 0) {
                break;
            }
            i++;
        }
        if (ig_events[i]) {
            continue;
        }

        /* Check events that are not system audit */
        i = 0;
        while (ns_events[i]) {
            if (strncmp(tmp_str, ns_events[i], strlen(ns_events[i]) - 1) == 0) {
                break;
            }
            i++;
        }

        tm_time = localtime((time_t *)&s_time);
        strftime(read_day, 23, "%Y %h %d %T", tm_time);
        tm_time = localtime((time_t *)&i_time);
        strftime(old_day, 23, "%Y %h %d %T", tm_time);

        if (json_output) {
            cJSON *event = cJSON_CreateObject();
            cJSON_AddStringToObject(event, "status", resolved == 0 ? "outstanding" : "resolved");
            cJSON_AddStringToObject(event, "readDay", read_day);
            cJSON_AddStringToObject(event, "oldDay", old_day);

            if (ns_events[i])
                cJSON_AddStringToObject(event, "event", tmp_str);
            else {
                char json_buffer[OS_MAXSTR + 1];
                snprintf(json_buffer, OS_MAXSTR, "%s%s", ns_events[i], tmp_str);
                cJSON_AddStringToObject(event, "event", json_buffer);
            }

            cJSON_AddItemToArray(json_output, event);
        } else if (csv_output) {
            printf("%s,%s,%s,%s%s\n", resolved == 0 ? "outstanding" : "resolved",
                   read_day, old_day,
                  ns_events[i] != NULL ? "" : "System Audit: ",
                   tmp_str);
        } else {
            if (!show_last) {
                printf("%s (first time detected: %s)\n", read_day, old_day);
            }

            if (ns_events[i]) {
                printf("%s\n\n", tmp_str);
            } else {
                printf("System Audit: %s\n\n", tmp_str);
            }
        }

        f_found++;
    }

    if (!f_found && !(csv_output || json_output)) {
        printf("** No entries found.\n");
    }

    return (0);
}

/* Print rootcheck db */
int print_rootcheck(const char *sk_name, const char *sk_ip, const char *fname,
                    int resolved, int csv_output, cJSON *json_output, int show_last)
{
    int ltime = 0;
    FILE *fp;
    char tmp_file[513];

    tmp_file[512] = '\0';

    if (sk_name == NULL) {
        /* Print database */
        snprintf(tmp_file, 512, "%s/rootcheck",
                 ROOTCHECK_DIR);

        fp = fopen(tmp_file, "r+");
    } else {
        /* Print database */
        snprintf(tmp_file, 512, "%s/(%s) %s->rootcheck",
                 ROOTCHECK_DIR,
                 sk_name,
                 sk_ip);

        fp = fopen(tmp_file, "r+");
    }

    if (fp) {
        /* Get last time of scan */
        ltime = _do_get_rootcheckscan(fp);
        if (!fname) {
            if (resolved == 1) {
                _do_print_rootcheck(fp, 1, ltime, csv_output, json_output, 0);
            } else if (resolved == 2) {
                _do_print_rootcheck(fp, 0, ltime, csv_output, json_output, show_last);
            } else {
                _do_print_rootcheck(fp, 1, ltime, csv_output, json_output, 0);
                _do_print_rootcheck(fp, 0, ltime, csv_output, json_output, show_last);

            }
        }
        fclose(fp);
    }

    return (0);
}

#endif

/* Build FIM maintenance marker path for local (sk_name NULL) or agent. */
void syscheck_maint_path(const char *sk_name, const char *sk_ip,
                         char *buf, size_t buflen)
{
    if (!sk_name) {
        snprintf(buf, buflen, "%s/.syscheck.maint", SYSCHECK_DIR);
    } else if (!sk_ip) {
        snprintf(buf, buflen, "%s/.%s.maint", SYSCHECK_DIR, sk_name);
    } else {
        snprintf(buf, buflen, "%s/.(%s) %s.maint", SYSCHECK_DIR, sk_name, sk_ip);
    }
}

/* Map analysisd lf->location ("syscheck", "(name) ip->syscheck", …) to marker. */
void syscheck_maint_path_from_location(const char *location,
                                       char *buf, size_t buflen)
{
    char base[OS_FLSIZE + 1];
    char *arrow;

    strncpy(base, location, OS_FLSIZE);
    base[OS_FLSIZE] = '\0';

    arrow = strstr(base, "->");
    if (arrow) {
        *arrow = '\0';
        snprintf(buf, buflen, "%s/.%s.maint", SYSCHECK_DIR, base);
        return;
    }

    if (strcmp(base, "syscheck") == 0 ||
            strcmp(base, "syscheck-registry") == 0) {
        snprintf(buf, buflen, "%s/.syscheck.maint", SYSCHECK_DIR);
        return;
    }

    snprintf(buf, buflen, "%s/.%s.maint", SYSCHECK_DIR, base);
}

int syscheck_maint_read_path(const char *path, syscheck_maint_info *info)
{
    FILE *fp;
    char line[256];
    struct stat st;

    memset(info, 0, sizeof(*info));

    if (stat(path, &st) != 0) {
        return (0);
    }

    info->enabled = 1;
    /* Legacy markers (#!maint only) have no enabled_at; use mtime. */
    info->enabled_at = st.st_mtime;

    fp = fopen(path, "r");
    if (!fp) {
        return (1);
    }

    while (fgets(line, sizeof(line), fp) != NULL) {
        char *nl = strchr(line, '\n');
        if (nl) {
            *nl = '\0';
        }
        if (strncmp(line, "enabled_at=", 11) == 0) {
            info->enabled_at = (time_t)strtoul(line + 11, NULL, 10);
        } else if (strncmp(line, "pending_end=", 12) == 0) {
            int v = atoi(line + 12);
            if (v <= 0) {
                info->pending_end = SYSCHECK_MAINT_PENDING_NONE;
            } else if (v >= SYSCHECK_MAINT_PENDING_ACTIVE) {
                info->pending_end = SYSCHECK_MAINT_PENDING_ACTIVE;
            } else {
                info->pending_end = SYSCHECK_MAINT_PENDING_WAIT;
            }
        } else if (strncmp(line, "silent_updates=", 15) == 0) {
            info->silent_updates = strtoul(line + 15, NULL, 10);
        }
    }

    fclose(fp);
    return (1);
}

int syscheck_maint_write_path(const char *path, const syscheck_maint_info *info)
{
    FILE *fp;
    int pend = info->pending_end;

    if (pend <= 0) {
        pend = SYSCHECK_MAINT_PENDING_NONE;
    } else if (pend >= SYSCHECK_MAINT_PENDING_ACTIVE) {
        pend = SYSCHECK_MAINT_PENDING_ACTIVE;
    } else {
        pend = SYSCHECK_MAINT_PENDING_WAIT;
    }

    fp = fopen(path, "w");
    if (!fp) {
        merror("%s: ERROR: Cannot write %s: %s", __local_name, path,
               strerror(errno));
        return (0);
    }

    fprintf(fp, "#!maint\n");
    fprintf(fp, "enabled_at=%ld\n", (long)info->enabled_at);
    fprintf(fp, "pending_end=%d\n", pend);
    fprintf(fp, "silent_updates=%lu\n", info->silent_updates);
    fclose(fp);
    return (1);
}

int syscheck_maint_get(const char *sk_name, const char *sk_ip,
                       syscheck_maint_info *info)
{
    char path[OS_FLSIZE + 1];

    syscheck_maint_path(sk_name, sk_ip, path, sizeof(path));
    return syscheck_maint_read_path(path, info);
}

int syscheck_maint_get_location(const char *location, syscheck_maint_info *info)
{
    char path[OS_FLSIZE + 1];

    syscheck_maint_path_from_location(location, path, sizeof(path));
    return syscheck_maint_read_path(path, info);
}

int syscheck_maint_is_enabled(const char *sk_name, const char *sk_ip)
{
    syscheck_maint_info info;

    return syscheck_maint_get(sk_name, sk_ip, &info) ? 1 : 0;
}

int syscheck_maint_is_enabled_location(const char *location)
{
    syscheck_maint_info info;

    return syscheck_maint_get_location(location, &info) ? 1 : 0;
}

int syscheck_maint_enable(const char *sk_name, const char *sk_ip)
{
    char path[OS_FLSIZE + 1];
    syscheck_maint_info info;

    syscheck_maint_path(sk_name, sk_ip, path, sizeof(path));
    memset(&info, 0, sizeof(info));
    info.enabled = 1;
    info.enabled_at = time(NULL);
    info.pending_end = 0;
    info.silent_updates = 0;
    /* Preserve silent_updates if re-enabling an existing marker. */
    {
        syscheck_maint_info old;
        if (syscheck_maint_read_path(path, &old)) {
            info.silent_updates = old.silent_updates;
            if (old.enabled_at > 0) {
                info.enabled_at = old.enabled_at;
            }
        }
    }
    return syscheck_maint_write_path(path, &info);
}

int syscheck_maint_disable(const char *sk_name, const char *sk_ip)
{
    char path[OS_FLSIZE + 1];

    syscheck_maint_path(sk_name, sk_ip, path, sizeof(path));
    if (unlink(path) != 0 && errno != ENOENT) {
        merror("%s: ERROR: Cannot delete %s: %s", __local_name, path,
               strerror(errno));
        return (0);
    }
    return (1);
}

int syscheck_maint_set_pending_end(const char *sk_name, const char *sk_ip,
                                   int pending)
{
    char path[OS_FLSIZE + 1];
    syscheck_maint_info info;

    syscheck_maint_path(sk_name, sk_ip, path, sizeof(path));
    if (!syscheck_maint_read_path(path, &info)) {
        return (0);
    }
    if (pending <= 0) {
        info.pending_end = SYSCHECK_MAINT_PENDING_NONE;
    } else if (pending >= SYSCHECK_MAINT_PENDING_ACTIVE) {
        info.pending_end = SYSCHECK_MAINT_PENDING_ACTIVE;
    } else {
        info.pending_end = SYSCHECK_MAINT_PENDING_WAIT;
    }
    return syscheck_maint_write_path(path, &info);
}

int syscheck_maint_set_pending_end_location(const char *location, int pending)
{
    char path[OS_FLSIZE + 1];
    syscheck_maint_info info;

    syscheck_maint_path_from_location(location, path, sizeof(path));
    if (!syscheck_maint_read_path(path, &info)) {
        return (0);
    }
    if (pending <= 0) {
        info.pending_end = SYSCHECK_MAINT_PENDING_NONE;
    } else if (pending >= SYSCHECK_MAINT_PENDING_ACTIVE) {
        info.pending_end = SYSCHECK_MAINT_PENDING_ACTIVE;
    } else {
        info.pending_end = SYSCHECK_MAINT_PENDING_WAIT;
    }
    return syscheck_maint_write_path(path, &info);
}

int syscheck_maint_clear_location(const char *location)
{
    char path[OS_FLSIZE + 1];

    syscheck_maint_path_from_location(location, path, sizeof(path));
    if (unlink(path) != 0 && errno != ENOENT) {
        merror("%s: ERROR: Cannot delete %s: %s", __local_name, path,
               strerror(errno));
        return (0);
    }
    return (1);
}

int syscheck_maint_bump_silent_location(const char *location)
{
    char path[OS_FLSIZE + 1];
    syscheck_maint_info info;

    syscheck_maint_path_from_location(location, path, sizeof(path));
    if (!syscheck_maint_read_path(path, &info)) {
        return (0);
    }
    info.silent_updates++;
    return syscheck_maint_write_path(path, &info);
}

void syscheck_maint_log_accept(const char *location, const char *kind,
                               const char *fpath)
{
    FILE *fp;
    time_t now = time(NULL);
    char tbuf[64];
    struct tm tm_buf;

    if (localtime_r(&now, &tm_buf) != NULL) {
        strftime(tbuf, sizeof(tbuf), "%F %T", &tm_buf);
    } else {
        snprintf(tbuf, sizeof(tbuf), "%ld", (long)now);
    }

    fp = fopen(FIM_MAINT_LOG, "a");
    if (!fp) {
        debug1("%s: Unable to open %s: %s", __local_name, FIM_MAINT_LOG,
               strerror(errno));
        return;
    }
    fprintf(fp, "%s %s %s %s\n", tbuf, location, kind, fpath);
    fclose(fp);
}

const char *syscheck_maint_list_tag(const syscheck_maint_info *info)
{
    if (!info->enabled) {
        return "";
    }
    if (info->pending_end) {
        return "Maint(pending-end)";
    }
    return "Maint";
}

/* Empty an agent database without following a link planted in the
 * ossec-owned queue directory. manage_agents still runs as root here.
 * No O_CREAT: a missing name is left missing. A hard link shares its
 * inode with another name, so it is left alone as well.
 */
static void _empty_db_file(const char *path)
{
#if defined(WIN32)
    FILE *fp;

    fp = fopen(path, "w");
    if (fp) {
        fclose(fp);
    }
#elif defined(O_NOFOLLOW)
    int fd;
    struct stat st;

    fd = open(path, O_WRONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        return;
    }
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_nlink == 1) {
        if (ftruncate(fd, 0) < 0) {
            merror("%s: ERROR: Cannot truncate %s: %s", __local_name, path,
                   strerror(errno));
        }
    }
    close(fd);
#else
    /* No way to refuse a symlink at open time. Do not create a missing
     * name, and do not open anything that is not already one regular file.
     */
    struct stat st;
    FILE *fp;

    if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode) || st.st_nlink != 1) {
        return;
    }
    fp = fopen(path, "w");
    if (fp) {
        fclose(fp);
    }
#endif
}

/* Delete syscheck db */
int delete_syscheck(const char *sk_name, const char *sk_ip, int full_delete)
{
    char tmp_file[513];

    tmp_file[512] = '\0';

    /* Delete related files */
    snprintf(tmp_file, 512, "%s/(%s) %s->syscheck",
             SYSCHECK_DIR,
             sk_name,
             sk_ip);

    _empty_db_file(tmp_file);

    if (full_delete) {
        if ((unlink(tmp_file)) < 0 && errno != ENOENT) {
            merror("%s: ERROR: Cannot unlink %s: %s", __local_name, tmp_file, strerror(errno));
        }
    }

    /* Delete cpt files */
    snprintf(tmp_file, 512, "%s/.(%s) %s->syscheck.cpt",
             SYSCHECK_DIR,
             sk_name,
             sk_ip);

    _empty_db_file(tmp_file);
    if ((unlink(tmp_file)) < 0 && errno != ENOENT) {
        merror("%s: ERROR: Cannot unlink %s: %s", __local_name, tmp_file, strerror(errno));
    }

    /* Delete FIM maintenance marker */
    syscheck_maint_path(sk_name, sk_ip, tmp_file, sizeof(tmp_file));
    if ((unlink(tmp_file)) < 0 && errno != ENOENT) {
        merror("%s: ERROR: Cannot unlink %s: %s", __local_name, tmp_file,
               strerror(errno));
    }

    /* Delete registry entries */
    snprintf(tmp_file, 512, "%s/(%s) %s->syscheck-registry",
             SYSCHECK_DIR,
             sk_name,
             sk_ip);

    _empty_db_file(tmp_file);
    if (full_delete) {
        if ((unlink(tmp_file)) < 0 && errno != ENOENT) {
            merror("%s: ERROR: Cannot unlink %s: %s", __local_name, tmp_file, strerror(errno));
        }
    }

    /* Delete cpt files */
    snprintf(tmp_file, 512, "%s/.(%s) %s->syscheck-registry.cpt",
             SYSCHECK_DIR,
             sk_name,
             sk_ip);

    _empty_db_file(tmp_file);
    if ((unlink(tmp_file)) < 0 && errno != ENOENT) {
        merror("%s: ERROR: Cannot unlink %s: %s", __local_name, tmp_file, strerror(errno));
    }

    return (1);
}

/* Delete rootcheck db */
int delete_rootcheck(const char *sk_name, const char *sk_ip, int full_delete)
{
    char tmp_file[513];

    tmp_file[512] = '\0';

    /* Delete related files */
    snprintf(tmp_file, 512, "%s/(%s) %s->rootcheck",
             ROOTCHECK_DIR,
             sk_name,
             sk_ip);

    _empty_db_file(tmp_file);

    if (full_delete) {
        if ((unlink(tmp_file)) < 0 && errno != ENOENT) {
            merror("%s: ERROR: Cannot unlink %s: %s", __local_name, tmp_file, strerror(errno));
        }
    }

    return (1);
}

/* Delete agent */
int delete_agentinfo(const char *name)
{
    const char *sk_name;
    char *sk_ip;
    char tmp_file[513];

    tmp_file[512] = '\0';

    /* Delete agent info */
    snprintf(tmp_file, 512, "%s/%s", AGENTINFO_DIR, name);
    if ((unlink(tmp_file)) < 0) {
        merror("%s: ERROR: Cannot unlink %s: %s", __local_name, tmp_file, strerror(errno));
    }

    /* Delete syscheck */
    sk_name = name;
    sk_ip = strrchr(name, '-');
    if (!sk_ip) {
        return (0);
    }

    *sk_ip = '\0';
    sk_ip++;

    /* Delete syscheck */
    delete_syscheck(sk_name, sk_ip, 1);

    /* Delete rootcheck */
    delete_rootcheck(sk_name, sk_ip, 1);

    return (1);
}

/* Print the text representation of the agent status */
const char *print_agent_status(int status)
{
    const char *status_str = "Never connected";

    if (status == GA_STATUS_ACTIVE) {
        status_str = "Active";
    } else if (status == GA_STATUS_NACTIVE) {
        status_str = "Disconnected";
    }

    return (status_str);
}

#ifndef WIN32
/* Non-windows functions from now on */

/* Send a message to an agent
 * Returns -1 on error
 */
int send_msg_to_agent(int msocket, const char *msg, const char *agt_id, const char *exec)
{
    int rc;
    char agt_msg[OS_SIZE_1024 + 1];

    agt_msg[OS_SIZE_1024] = '\0';

    if (!exec) {
        snprintf(agt_msg, OS_SIZE_1024,
                 "%s %c%c%c %s %s",
                 "(msg_to_agent) []",
                 (agt_id == NULL) ? ALL_AGENTS_C : NONE_C,
                 NO_AR_C,
                 (agt_id != NULL) ? SPECIFIC_AGENT_C : NONE_C,
                 agt_id != NULL ? agt_id : "(null)",
                 msg);
    } else {
        snprintf(agt_msg, OS_SIZE_1024,
                 "%s %c%c%c %s %s - %s (from_the_server) (no_rule_id)",
                 "(msg_to_agent) []",
                 (agt_id == NULL) ? ALL_AGENTS_C : NONE_C,
                 NONE_C,
                 (agt_id != NULL) ? SPECIFIC_AGENT_C : NONE_C,
                 agt_id != NULL ? agt_id : "(null)",
                 msg, exec);

    }

    if ((rc = OS_SendUnix(msocket, agt_msg, 0)) < 0) {
        if (rc == OS_SOCKBUSY) {
            merror("%s: ERROR: Remoted socket busy.", __local_name);
        } else {
            merror("%s: ERROR: Remoted socket error.", __local_name);
        }
        merror("%s: Error communicating with remoted queue (%d).",
               __local_name, rc);

        return (-1);
    }

    return (0);
}

/* Connect to remoted to be able to send messages to the agents
 * Returns the socket on success or -1 on failure
 */
int connect_to_remoted()
{
    int arq = -1;

    if ((arq = StartMQ(ARQUEUE, WRITE)) < 0) {
        merror(ARQ_ERROR, __local_name);
        return (-1);
    }

    return (arq);
}

const char *agent_file_perm(char *perm)
{
	/* rwxrwxrwx0 -> 10 */
	static char permissions[10];
	mode_t mode = 0;

	/* octal or decimal */
	mode = (mode_t) strtoul(perm, 0, strlen(perm) == 3 ? 8 : 10);

	permissions[0] = (mode & S_IRUSR) ? 'r' : '-';
	permissions[1] = (mode & S_IWUSR) ? 'w' : '-';
	permissions[2] = (mode & S_ISUID) ? 's' : (mode & S_IXUSR) ? 'x' : '-';
	permissions[3] = (mode & S_IRGRP) ? 'r' : '-';
	permissions[4] = (mode & S_IWGRP) ? 'w' : '-';
	permissions[5] = (mode & S_ISGID) ? 's' : (mode & S_IXGRP) ? 'x' : '-';
	permissions[6] = (mode & S_IROTH) ? 'r' : '-';
	permissions[7] = (mode & S_IWOTH) ? 'w' : '-';
	permissions[8] = (mode & S_ISVTX) ? 't' : (mode & S_IXOTH) ? 'x' : '-';
    permissions[9] = '\0';

	return &permissions[0];
}

#endif /* !WIN32 */

/* Internal function. Extract last time of scan from rootcheck/syscheck. */
static int _get_time_rkscan(const char *agent_name, const char *agent_ip, agent_info *agt_info)
{
    FILE *fp;
    char buf[1024 + 1];

    /* Agent name of null, means it is the server info */
    if (agent_name == NULL) {
        snprintf(buf, 1024, "%s/rootcheck",
                 ROOTCHECK_DIR);
    } else {
        snprintf(buf, 1024, "%s/(%s) %s->rootcheck",
                 ROOTCHECK_DIR, agent_name, agent_ip);
    }

    /* If file is not there, set to unknown */
    fp = fopen(buf, "r");
    if (!fp) {
        os_strdup("Unknown", agt_info->rootcheck_time);
        os_strdup("Unknown", agt_info->rootcheck_endtime);
        os_strdup("Unknown", agt_info->syscheck_time);
        os_strdup("Unknown", agt_info->syscheck_endtime);
        return (0);
    }

    while (fgets(buf, 1024, fp) != NULL) {
        char *tmp_str = NULL;

        /* Remove newline */
        tmp_str = strchr(buf, '\n');
        if (tmp_str) {
            *tmp_str = '\0';
        }

        tmp_str = strstr(buf, "Starting syscheck scan");
        if (tmp_str) {
            time_t s_time = 0;
            tmp_str = buf + 1;

            s_time = (time_t)atoi(tmp_str);
            os_strdup(ctime(&s_time), agt_info->syscheck_time);

            /* Remove newline */
            tmp_str = strchr(agt_info->syscheck_time, '\n');
            if (tmp_str) {
                *tmp_str = '\0';
            }

            continue;
        }

        tmp_str = strstr(buf, "Ending syscheck scan");
        if (tmp_str) {
            time_t s_time = 0;
            tmp_str = buf + 1;

            s_time = (time_t)atoi(tmp_str);

            os_strdup(ctime(&s_time), agt_info->syscheck_endtime);

            /* Remove newline */
            tmp_str = strchr(agt_info->syscheck_endtime, '\n');
            if (tmp_str) {
                *tmp_str = '\0';
            }

            continue;
        }

        tmp_str = strstr(buf, "Starting rootcheck scan");
        if (tmp_str) {
            time_t s_time = 0;
            tmp_str = buf + 1;

            s_time = (time_t)atoi(tmp_str);

            os_strdup(ctime(&s_time), agt_info->rootcheck_time);

            /* Remove newline */
            tmp_str = strchr(agt_info->rootcheck_time, '\n');
            if (tmp_str) {
                *tmp_str = '\0';
            }

            continue;
        }

        tmp_str = strstr(buf, "Ending rootcheck scan");
        if (tmp_str) {
            time_t s_time = 0;
            tmp_str = buf + 1;
            s_time = (time_t)atoi(tmp_str);
            os_strdup(ctime(&s_time), agt_info->rootcheck_endtime);

            /* Remove newline */
            tmp_str = strchr(agt_info->rootcheck_endtime, '\n');
            if (tmp_str) {
                *tmp_str = '\0';
            }

            continue;
        }
    }

    /* Set unknown values */
    if (!agt_info->rootcheck_time) {
        os_strdup("Unknown", agt_info->rootcheck_time);
    }
    if (!agt_info->rootcheck_endtime) {
        os_strdup("Unknown", agt_info->rootcheck_endtime);
    }
    if (!agt_info->syscheck_time) {
        os_strdup("Unknown", agt_info->syscheck_time);
    }
    if (!agt_info->syscheck_endtime) {
        os_strdup("Unknown", agt_info->syscheck_endtime);
    }

    fclose(fp);
    return (0);
}

/* Internal function. Extract last time of scan from rootcheck/syscheck. */
static char *_get_agent_keepalive(const char *agent_name, const char *agent_ip)
{
    char buf[1024 + 1];
    struct stat file_status;

    /* No keepalive for the server */
    if (!agent_name) {
        return (strdup("Not available"));
    }

    snprintf(buf, 1024, "%s/%s-%s", AGENTINFO_DIR, agent_name, agent_ip);
    if (stat(buf, &file_status) < 0) {
        return (strdup("Unknown"));
    }

    return (strdup(ctime(&file_status.st_mtime)));
}

/* Internal function. Extract operating system. */
static int _get_agent_os(const char *agent_name, const char *agent_ip, agent_info *agt_info)
{
    FILE *fp;
    char buf[1024 + 1];

    /* Get server info */
    if (!agent_name) {
        char *ossec_version = NULL;
        agt_info->os = getuname();
        os_strdup(__ossec_name " " __ossec_version, agt_info->version);

        /* Remove newline */
        ossec_version = strchr(agt_info->os, '\n');
        if (ossec_version) {
            *ossec_version = '\0';
        }

        ossec_version = strstr(agt_info->os, " - ");
        if (ossec_version) {
            *ossec_version = '\0';
        }

        return (0);
    }

    snprintf(buf, 1024, "%s/%s-%s", AGENTINFO_DIR, agent_name, agent_ip);
    fp = fopen(buf, "r");
    if (!fp) {
        os_strdup("Unknown", agt_info->os);
        os_strdup("Unknown", agt_info->version);
        return (0);
    }

    if (fgets(buf, 1024, fp)) {
        char *ossec_version = NULL;

        /* Remove newline */
        ossec_version = strchr(buf, '\n');
        if (ossec_version) {
            *ossec_version = '\0';
        }

        ossec_version = strstr(buf, " - ");
        if (ossec_version) {
            *ossec_version = '\0';
            ossec_version += 3;

            os_calloc(1024 + 1, sizeof(char), agt_info->version);
            strncpy(agt_info->version, ossec_version, 1024);
        }

        os_strdup(buf, agt_info->os);
        
        while (fgets(buf, 1024, fp)) {
             char *tmp;
             if ((tmp = strstr(buf, "crypto_method:")) != NULL) {
                 tmp += 14;
                 /* Remove newline */
                 char *nl = strchr(tmp, '\n');
                 if (nl) *nl = '\0';
                 /* Validate value before storing */
                 if (strcmp(tmp, "aes") == 0 || strcmp(tmp, "blowfish") == 0) {
                     os_strdup(tmp, agt_info->crypto_method);
                 }
             }
        }
        fclose(fp);

        return (1);
    }

    fclose(fp);

    os_strdup("Unknown", agt_info->os);
    os_strdup("Unknown", agt_info->version);

    return (0);
}

/* Get information from an agent */
agent_info *get_agent_info(const char *agent_name, const char *agent_ip)
{
    char *agent_ip_pt = NULL;
    char *tmp_str = NULL;

    agent_info *agt_info = NULL;

    /* Remove the "/", since it is not present on the file */
    if ((agent_ip_pt = strchr(agent_ip, '/'))) {
        *agent_ip_pt = '\0';
    }

    /* Allocate memory for the info structure */
    os_calloc(1, sizeof(agent_info), agt_info);

    /* Zero the values */
    agt_info->rootcheck_time = NULL;
    agt_info->rootcheck_endtime = NULL;
    agt_info->syscheck_time = NULL;
    agt_info->syscheck_endtime = NULL;
    agt_info->os = NULL;
    agt_info->version = NULL;
    agt_info->crypto_method = NULL;
    agt_info->last_keepalive = NULL;

    /* Get information about the OS */
    _get_agent_os(agent_name, agent_ip, agt_info);
    _get_time_rkscan(agent_name, agent_ip, agt_info);
    agt_info->last_keepalive = _get_agent_keepalive(agent_name, agent_ip);

    /* Remove newline from keepalive */
    tmp_str = strchr(agt_info->last_keepalive, '\n');
    if (tmp_str) {
        *tmp_str = '\0';
    }

    /* Set back the IP address */
    if (agent_ip_pt) {
        *agent_ip_pt = '/';
    }

    return (agt_info);
}

/* Gets the status of an agent, based on the name / IP address */
int get_agent_status(const char *agent_name, const char *agent_ip)
{
    char tmp_file[513];
    char *agent_ip_pt = NULL;
    struct stat file_status;

    tmp_file[512] = '\0';

    /* Server info */
    if (agent_name == NULL) {
        return (GA_STATUS_ACTIVE);
    }

    /* Remove the  "/", since it is not present on the file */
    if ((agent_ip_pt = strchr(agent_ip, '/'))) {
        *agent_ip_pt = '\0';
    }

    snprintf(tmp_file, 512, "%s/%s-%s", AGENTINFO_DIR, agent_name, agent_ip);

    /* Set back the IP address */
    if (agent_ip_pt) {
        *agent_ip_pt = '/';
    }

    if (stat(tmp_file, &file_status) < 0) {
        return (GA_STATUS_INV);
    }

    if (file_status.st_mtime > (time(0) - (3 * get_notify_time() + 30))) {
        return (GA_STATUS_ACTIVE);
    }

    return (GA_STATUS_NACTIVE);
}

/*
 * Build name-ip strings for agents still present in client.keys.
 * Orphaned queue/agent-info files from deleted agents are ignored (#244).
 */
static char **load_registered_agent_info_names(size_t *count)
{
    FILE *fp;
    char buffer[OS_BUFFER_SIZE + 1];
    char **names = NULL;
    size_t n = 0;

    *count = 0;

    fp = fopen(KEYS_FILE, "r");
    if (!fp) {
        return (NULL);
    }

    while (fgets(buffer, OS_BUFFER_SIZE, fp) != NULL) {
        char *tmp_str;
        char *name;
        char *ip;
        char expected[OS_SIZE_1024 + 1];

        if ((buffer[0] == '#') || (buffer[0] == ' ')) {
            continue;
        }

        /* id */
        tmp_str = strchr(buffer, ' ');
        if (!tmp_str) {
            continue;
        }
        tmp_str++;

        /* Removed / placeholder entry kept for ID reuse */
        if (*tmp_str == '#') {
            continue;
        }

        name = tmp_str;
        tmp_str = strchr(tmp_str, ' ');
        if (!tmp_str) {
            continue;
        }
        *tmp_str = '\0';
        tmp_str++;

        ip = tmp_str;
        tmp_str = strchr(tmp_str, ' ');
        if (!tmp_str) {
            continue;
        }
        *tmp_str = '\0';

        /* Match remoted agent-info naming (CIDR slash stripped) */
        tmp_str = strchr(ip, '/');
        if (tmp_str) {
            *tmp_str = '\0';
        }

        snprintf(expected, sizeof(expected), "%s-%s", name, ip);

        names = (char **)realloc(names, (n + 1) * sizeof(char *));
        if (!names) {
            ErrorExit(MEM_ERROR, __local_name, errno, strerror(errno));
        }
        os_strdup(expected, names[n]);
        n++;
    }

    fclose(fp);
    *count = n;
    return (names);
}

static int agent_info_name_registered(char **names, size_t count,
                                      const char *d_name)
{
    size_t i;

    for (i = 0; i < count; i++) {
        if (strcmp(names[i], d_name) == 0) {
            return (1);
        }
    }

    return (0);
}

static void free_registered_agent_info_names(char **names, size_t count)
{
    size_t i;

    if (!names) {
        return;
    }

    for (i = 0; i < count; i++) {
        free(names[i]);
    }
    free(names);
}

/* List available agents with specified timeout */
char **get_agents_with_timeout(int flag, int timeout)
{
    size_t f_size = 0;
    char **f_files = NULL;
    DIR *dp;
    struct dirent *entry;
    char **registered = NULL;
    size_t registered_count = 0;

    /* Open the directory */
    dp = opendir(AGENTINFO_DIR);
    if (!dp) {
        merror("%s: Error opening directory: '%s': %s ",
               __local_name,
               AGENTINFO_DIR,
               strerror(errno));
        return (NULL);
    }

    registered = load_registered_agent_info_names(&registered_count);

    /* Read directory */
    while ((entry = readdir(dp)) != NULL) {
        int status = 0;
        char tmp_file[513];
        tmp_file[512] = '\0';

        /* Ignore . and ..  */
        if ((strcmp(entry->d_name, ".") == 0) ||
                (strcmp(entry->d_name, "..") == 0)) {
            continue;
        }

        /* Skip agent-info left behind after agent removal (#244) */
        if (!agent_info_name_registered(registered, registered_count,
                                        entry->d_name)) {
            continue;
        }

        snprintf(tmp_file, 512, "%s/%s", AGENTINFO_DIR, entry->d_name);

        if (flag != GA_ALL) {
            struct stat file_status;

            if (stat(tmp_file, &file_status) < 0) {
                continue;
            }

            if (file_status.st_mtime > (time(0) - (3 * timeout + 30))) {
                status = 1;
                if (flag == GA_NOTACTIVE) {
                    continue;
                }
            } else {
                if (flag == GA_ACTIVE) {
                    continue;
                }
            }
        }

        f_files = (char **)realloc(f_files, (f_size + 2) * sizeof(char *));
        if (!f_files) {
            ErrorExit(MEM_ERROR, __local_name, errno, strerror(errno));
        }

        /* Add agent entry */
        if (flag == GA_ALL_WSTATUS) {
            char agt_stat[512];

            snprintf(agt_stat, sizeof(agt_stat) - 1, "%s %s",
                     entry->d_name, status == 1 ? "active" : "disconnected");

            os_strdup(agt_stat, f_files[f_size]);
        } else {
            os_strdup(entry->d_name, f_files[f_size]);
        }

        f_files[f_size + 1] = NULL;

        f_size++;
    }

    free_registered_agent_info_names(registered, registered_count);
    closedir(dp);
    return (f_files);
}

/* List available agents */
char **get_agents(int flag) {
  return get_agents_with_timeout(flag, get_notify_time());
}
