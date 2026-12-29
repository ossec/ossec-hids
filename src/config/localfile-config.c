/* Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "shared.h"
#include "localfile-config.h"
#include "config.h"

/* Zero a newly allocated logreader slot (os_realloc does not clear memory). */
static void init_empty_logreader(logreader *lr)
{
    memset(lr, 0, sizeof(*lr));
    lr->ign = 360;
}

/* One wildcard must not add an unbounded number of open files.
 * Unset means the shipped default. */
static int wildcard_file_cap(const logreader_config *log_config)
{
    if (!log_config || log_config->max_wildcard_files <= 0) {
        return 256;
    }
    return log_config->max_wildcard_files;
}

#ifdef WIN32
/* True if path has a real * / ? wildcard (ignore '?' in a \\?\ prefix). */
static int localfile_has_win_wildcard(const char *path)
{
    const char *p = path;

    if (p[0] && p[1] && p[2] && p[3] &&
            (p[0] == '\\' || p[0] == '/') &&
            (p[1] == '\\' || p[1] == '/') &&
            p[2] == '?' &&
            (p[3] == '\\' || p[3] == '/')) {
        p += 4;
    }
    return (strchr(p, '*') != NULL || strchr(p, '?') != NULL);
}
#endif

int Read_Localfile(XML_NODE node, void *d1, __attribute__((unused)) void *d2)
{
    unsigned int pl = 0;
    unsigned int i = 0;
    unsigned int glob_set = 0;
    char *saved_ml_re = NULL;
    char saved_ml_match = ML_MATCH_START;
    char saved_ml_replace = ML_REPLACE_WSPACE;
    int saved_ml_timeout = ML_DEFAULT_TIMEOUT;

    /* XML Definitions */
    const char *xml_localfile_location = "location";
    const char *xml_localfile_command = "command";
    const char *xml_localfile_logformat = "log_format";
    const char *xml_localfile_frequency = "frequency";
    const char *xml_localfile_alias = "alias";
    const char *xml_localfile_future = "only-future-events";
    const char *xml_localfile_query = "query";
    const char *xml_localfile_ml_regex = "multiline_regex";

    logreader *logf;
    logreader_config *log_config;

    log_config = (logreader_config *)d1;

    /* If config is not set, create it */
    if (!log_config->config) {
        os_calloc(2, sizeof(logreader), log_config->config);
        logf = log_config->config;
        init_empty_logreader(&logf[0]);
        init_empty_logreader(&logf[1]);
    } else {
        logf = log_config->config;
        while (logf[pl].file != NULL) {
            pl++;
        }

        /* Allocate more memory and zero both the slot we are about to fill
         * and the new sentinel slot (os_realloc does not clear memory). */
        os_realloc(logf, (pl + 2)*sizeof(logreader), log_config->config);
        logf = log_config->config;
        init_empty_logreader(&logf[pl]);
        init_empty_logreader(&logf[pl + 1]);
    }


    /* Search for entries related to files */
    i = 0;
    while (node[i]) {
        if (!node[i]->element) {
            merror(XML_ELEMNULL, __local_name);
            return (OS_INVALID);
        } else if (!node[i]->content) {
            merror(XML_VALUENULL, __local_name, node[i]->element);
            return (OS_INVALID);
        } else if (strcmp(node[i]->element, xml_localfile_future) == 0) {
            if (strcmp(node[i]->content, "yes") == 0) {
                logf[pl].future = 1;
            }
        } else if (strcmp(node[i]->element, xml_localfile_query) == 0) {
            os_strdup(node[i]->content, logf[pl].query);
        } else if (strcmp(node[i]->element, xml_localfile_ml_regex) == 0) {
            OSPcre2 test_re;
            int att = 0;

            if (node[i]->content[0] == '\0') {
                merror(XML_VALUENULL, __local_name, node[i]->element);
                return (OS_INVALID);
            }
            memset(&test_re, 0, sizeof(test_re));
            if (!OSPcre2_Compile(node[i]->content, &test_re, 0)) {
                merror(XML_VALUEERR, __local_name, node[i]->element,
                       node[i]->content);
                return (OS_INVALID);
            }
            OSPcre2_FreePattern(&test_re);

            free(logf[pl].multiline_regex);
            os_strdup(node[i]->content, logf[pl].multiline_regex);
            logf[pl].multiline_match = ML_MATCH_START;
            logf[pl].multiline_replace = ML_REPLACE_WSPACE;
            logf[pl].multiline_timeout = ML_DEFAULT_TIMEOUT;

            if (node[i]->attributes && node[i]->values) {
                while (node[i]->attributes[att] && node[i]->values[att]) {
                    if (strcmp(node[i]->attributes[att], "match") == 0) {
                        if (strcmp(node[i]->values[att], "start") == 0) {
                            logf[pl].multiline_match = ML_MATCH_START;
                        } else if (strcmp(node[i]->values[att], "all") == 0) {
                            logf[pl].multiline_match = ML_MATCH_ALL;
                        } else if (strcmp(node[i]->values[att], "end") == 0) {
                            logf[pl].multiline_match = ML_MATCH_END;
                        } else {
                            merror(XML_VALUEERR, __local_name,
                                   node[i]->attributes[att],
                                   node[i]->values[att]);
                            return (OS_INVALID);
                        }
                    } else if (strcmp(node[i]->attributes[att], "replace") == 0) {
                        if (strcmp(node[i]->values[att], "wspace") == 0) {
                            logf[pl].multiline_replace = ML_REPLACE_WSPACE;
                        } else if (strcmp(node[i]->values[att], "no-replace") == 0) {
                            logf[pl].multiline_replace = ML_REPLACE_NO_REPLACE;
                        } else if (strcmp(node[i]->values[att], "none") == 0) {
                            logf[pl].multiline_replace = ML_REPLACE_NONE;
                        } else {
                            merror(XML_VALUEERR, __local_name,
                                   node[i]->attributes[att],
                                   node[i]->values[att]);
                            return (OS_INVALID);
                        }
                    } else if (strcmp(node[i]->attributes[att], "timeout") == 0) {
                        char *endp = NULL;
                        long tval;
                        errno = 0;
                        tval = strtol(node[i]->values[att], &endp, 10);
                        if (errno != 0 || !endp || endp == node[i]->values[att] ||
                                *endp != '\0' || tval < 1 || tval > ML_MAX_TIMEOUT) {
                            merror(XML_VALUEERR, __local_name,
                                   node[i]->attributes[att],
                                   node[i]->values[att]);
                            return (OS_INVALID);
                        }
                        logf[pl].multiline_timeout = (int)tval;
                    } else {
                        merror(XML_INVELEM, __local_name,
                               node[i]->attributes[att]);
                        return (OS_INVALID);
                    }
                    att++;
                }
            }
            saved_ml_re = logf[pl].multiline_regex;
            saved_ml_match = logf[pl].multiline_match;
            saved_ml_replace = logf[pl].multiline_replace;
            saved_ml_timeout = logf[pl].multiline_timeout;
        } else if (strcmp(node[i]->element, xml_localfile_command) == 0) {
            /* We don't accept remote commands from the manager - just in case */
            if (log_config->agent_cfg == 1 && log_config->accept_remote == 0) {
                merror("%s: Remote commands are not accepted from the manager. "
                       "Ignoring it on the agent.conf", __local_name);

                logf[pl].file = NULL;
                logf[pl].ffile = NULL;
                logf[pl].command = NULL;
                logf[pl].alias = NULL;
                logf[pl].logformat = NULL;
                logf[pl].fp = NULL;
                return (OS_INVALID);
            }

            os_strdup(node[i]->content, logf[pl].file);
            logf[pl].command = logf[pl].file;
        } else if (strcmp(node[i]->element, xml_localfile_frequency) == 0) {

            if(strcmp(node[i]->content,  "hourly") == 0)
            {
                logf[pl].ign = 3600;
            }
            else if(strcmp(node[i]->content,  "daily") == 0)
            {
                logf[pl].ign = 86400;
            }
            else
            {

                if (!OS_StrIsNum(node[i]->content)) {
                    merror(XML_VALUEERR, __local_name, node[i]->element, node[i]->content);
                    return (OS_INVALID);
                }

                logf[pl].ign = atoi(node[i]->content);
            }
        } else if (strcmp(node[i]->element, xml_localfile_location) == 0) {
        #ifdef WIN32
            /* Expand variables on Windows */
            if (strchr(node[i]->content, '%')) {
                int expandreturn = 0;
                char newfile[OS_MAXSTR + 1];

                newfile[OS_MAXSTR] = '\0';
                expandreturn = ExpandEnvironmentStrings(node[i]->content,
                                                        newfile, OS_MAXSTR);

                if ((expandreturn > 0) && (expandreturn < OS_MAXSTR)) {
                    free(node[i]->content);

                    os_strdup(newfile, node[i]->content);
                }
            }
            /* Drop the entry. Opening a UNC path or mapped drive here
             * authenticates the service account to that server.
             */
            if (os_win_network_path(node[i]->content)) {
                merror(WIN_NETPATH, __local_name, node[i]->content);
                if (logf[pl].command != logf[pl].file) {
                    free(logf[pl].command);
                }
                free(logf[pl].file);
                free(logf[pl].ffile);
                free(logf[pl].logformat);
                free(logf[pl].alias);
                free(logf[pl].query);
                logf[pl].file = NULL;
                logf[pl].command = NULL;
                logf[pl].ffile = NULL;
                logf[pl].logformat = NULL;
                logf[pl].alias = NULL;
                logf[pl].query = NULL;
                return (0);
            }
        #endif

            /* Glob / wildcard expansion (* and ?; '[' on Unix glob only).
             * Windows uses expand_win32_wildcards() (FindFirstFile per path
             * component) so multi-segment patterns work (#1954).
             */
#ifdef WIN32
            if (localfile_has_win_wildcard(node[i]->content)) {
                char **paths;
                int g;

                paths = expand_win32_wildcards(node[i]->content);
                if (!paths || !paths[0]) {
                    /* Same soft-fail as POSIX glob() != 0: keep the literal
                     * pattern so an empty directory does not abort the agent.
                     * Do not set glob_set: failed expansion is a single entry.
                     */
                    merror(GLOB_ERROR, __local_name, node[i]->content);
                    if (paths) {
                        free(paths);
                    }
                    os_strdup(node[i]->content, logf[pl].file);
                    i++;
                    continue;
                }

                if (glob_set == 0) {
                    glob_set = pl + 1;
                }

                int cap = wildcard_file_cap(log_config);

                for (g = 0; paths[g] != NULL; g++) {
                    if (g >= cap) {
                        merror(GLOB_MAXFILES, __local_name, node[i]->content, cap);
                        for (; paths[g] != NULL; g++) {
                            free(paths[g]);
                        }
                        break;
                    }
                    /* Expanded names are real files. A '%' in the filename
                     * is literal (for example 100%done.log), not a strftime
                     * template. The template lives on the configured location.
                     */
                    os_strdup(paths[g], logf[pl].file);
                    free(paths[g]);

                    pl++;
                    os_realloc(logf, (pl + 2) * sizeof(logreader),
                               log_config->config);
                    logf = log_config->config;
                    init_empty_logreader(&logf[pl]);
                    init_empty_logreader(&logf[pl + 1]);
                }
                free(paths);
            } else if (strchr(node[i]->content, '%'))
#else /* !WIN32 */
            if (strchr(node[i]->content, '*') ||
                    strchr(node[i]->content, '?') ||
                    strchr(node[i]->content, '[')) {
                glob_t g;
                /* Index into this location's glob() result: every
                 * <location> gets its own gl_pathv, so start from 0.
                 */
                int glob_offset = 0;

                if (glob(node[i]->content, 0, NULL, &g) != 0) {
                    /* Soft-fail: keep the literal pattern. Do not set
                     * glob_set so validation does not pl-- on a single slot.
                     */
                    merror(GLOB_ERROR, __local_name, node[i]->content);
                    os_strdup(node[i]->content, logf[pl].file);
                    i++;
                    continue;
                }

                /* First successful glob expansion marks the slot range. */
                if (glob_set == 0) {
                    glob_set = pl + 1;
                }

                /* Check when nothing is found */
                if (g.gl_pathv[glob_offset] == NULL) {
                    merror(GLOB_NFOUND, __local_name, node[i]->content);
                    globfree(&g);
                    return (OS_INVALID);
                }


                int cap = wildcard_file_cap(log_config);

                while (g.gl_pathv[glob_offset] != NULL) {
                    if (glob_offset >= cap) {
                        merror(GLOB_MAXFILES, __local_name, node[i]->content, cap);
                        break;
                    }

                    /* Expanded names are real files. A '%' in the filename
                     * is literal (for example 100%done.log), not a strftime
                     * template: the template lives on the configured
                     * location, and glob() was run on it unexpanded.
                     */
                    os_strdup(g.gl_pathv[glob_offset], logf[pl].file);

                    glob_offset++;

                    /* Now we need to create another file entry */
                    pl++;
                    os_realloc(logf, (pl + 2) * sizeof(logreader),
                               log_config->config);
                    logf = log_config->config;
                    init_empty_logreader(&logf[pl]);
                    init_empty_logreader(&logf[pl + 1]);
                }


                globfree(&g);
            } else if (strchr(node[i]->content, '%'))
#endif /* WIN32 */

            /* We need the format file (based on date) */
            {
                struct tm *p;
                time_t l_time = time(0);
                char lfile[OS_FLSIZE + 1];
                size_t ret;

                p = localtime(&l_time);

                lfile[OS_FLSIZE] = '\0';
                ret = strftime(lfile, OS_FLSIZE, node[i]->content, p);
                if (ret != 0) {
                    os_strdup(node[i]->content, logf[pl].ffile);
                }

                os_strdup(node[i]->content, logf[pl].file);
            }

            /* Normal file */
            else {
                os_strdup(node[i]->content, logf[pl].file);
            }
        }

        /* Get log format */
        else if (strcasecmp(node[i]->element, xml_localfile_logformat) == 0) {
            os_strdup(node[i]->content, logf[pl].logformat);

            if (strcmp(logf[pl].logformat, "syslog") == 0) {
            } else if (strcmp(logf[pl].logformat, "generic") == 0) {
            } else if (strcmp(logf[pl].logformat, "snort-full") == 0) {
            } else if (strcmp(logf[pl].logformat, "snort-fast") == 0) {
            } else if (strcmp(logf[pl].logformat, "apache") == 0) {
            } else if (strcmp(logf[pl].logformat, "iis") == 0) {
            } else if (strcmp(logf[pl].logformat, "squid") == 0) {
            } else if (strcmp(logf[pl].logformat, "nmapg") == 0) {
            } else if (strcmp(logf[pl].logformat, "mysql_log") == 0) {
            } else if (strcmp(logf[pl].logformat, "ossecalert") == 0) {
            } else if (strcmp(logf[pl].logformat, "mssql_log") == 0) {
            } else if (strcmp(logf[pl].logformat, "postgresql_log") == 0) {
            } else if (strcmp(logf[pl].logformat, "djb-multilog") == 0) {
            } else if (strcmp(logf[pl].logformat, "syslog-pipe") == 0) {
            } else if (strcmp(logf[pl].logformat, "command") == 0) {
            } else if (strcmp(logf[pl].logformat, "full_command") == 0) {
            } else if (strcmp(logf[pl].logformat, "audit") == 0) {
            } else if (strcmp(logf[pl].logformat, "modsec-audit") == 0) {
            } else if (strcmp(logf[pl].logformat, "journald") == 0) {
            } else if (strcmp(logf[pl].logformat, "multi-line_indented") == 0) {
            } else if (strcmp(logf[pl].logformat, "multi-line-regex") == 0) {
            } else if (strncmp(logf[pl].logformat, "multi-line", 10) == 0) {
                int x = 0;
                char *lines = logf[pl].logformat + 10;

                while (lines[0] == ' ') {
                    lines++;
                }

                if (lines[0] != ':') {
                    merror(XML_VALUEERR, __local_name, node[i]->element, node[i]->content);
                    return (OS_INVALID);
                }
                lines++;

                while (*lines == ' ') {
                    lines++;
                }

                while (lines[x] >= '0' && lines[x] <= '9') {
                    x++;
                }

                while (lines[x] == ' ') {
                    x++;
                }

                if (lines[x] != '\0') {
                    merror(XML_VALUEERR, __local_name, node[i]->element, node[i]->content);
                    return (OS_INVALID);
                }

                /* Only the number of lines is kept. Move it to the start of
                 * the string: logcollector frees this pointer when it drops
                 * a duplicated entry.
                 */
                memmove(logf[pl].logformat, lines, strlen(lines) + 1);
            } else if (strcmp(logf[pl].logformat, EVENTLOG) == 0) {
            } else if (strcmp(logf[pl].logformat, EVENTCHANNEL) == 0) {
            } else {
                merror(XML_VALUEERR, __local_name, node[i]->element, node[i]->content);
                return (OS_INVALID);
            }
        } else if (strcasecmp(node[i]->element, xml_localfile_alias) == 0) {
            os_strdup(node[i]->content, logf[pl].alias);
        } else {
            merror(XML_INVELEM, __local_name, node[i]->element);
            return (OS_INVALID);
        }

        i++;
    }

    /* Validate glob entries */
    if (glob_set) {
        char *format;
        char *ml_re = saved_ml_re;
        char ml_match = saved_ml_match;
        char ml_replace = saved_ml_replace;
        int ml_timeout = saved_ml_timeout;

        /* Get log format */
        if (logf[pl].logformat) {
            format = logf[pl].logformat;
        } else if (logf[glob_set - 1].logformat) {
            format = logf[glob_set - 1].logformat;
        } else {
            merror(MISS_LOG_FORMAT, __local_name);
            return (OS_INVALID);
        }

        /* The last entry is always null on glob */
        pl--;

        /* Set format for all entries. Every entry gets its own copy so
         * logcollector can free a dropped duplicate without looking at the
         * other entries of the glob.
         */
        for (i = (glob_set - 1); i <= pl; i++) {
            /* Every entry must be valid */
            if (!logf[i].file) {
                merror(MISS_FILE, __local_name);
                return (OS_INVALID);
            }

            if (logf[i].logformat == NULL) {
                os_strdup(format, logf[i].logformat);
            }

            if (ml_re) {
                if (logf[i].multiline_regex == NULL) {
                    os_strdup(ml_re, logf[i].multiline_regex);
                }
                logf[i].multiline_match = ml_match;
                logf[i].multiline_replace = ml_replace;
                logf[i].multiline_timeout = ml_timeout;
            }
        }

        /* A format or option given after the location sits on the empty slot
         * that ends the list; it was copied to the entries above.
         */
        if (!logf[pl + 1].file && logf[pl + 1].logformat) {
            free(logf[pl + 1].logformat);
            logf[pl + 1].logformat = NULL;
        }
        if (!logf[pl + 1].file && logf[pl + 1].multiline_regex) {
            free(logf[pl + 1].multiline_regex);
            logf[pl + 1].multiline_regex = NULL;
        }
    }

    /* Missing log format */
    if (!logf[pl].logformat) {
        merror(MISS_LOG_FORMAT, __local_name);
        return (OS_INVALID);
    }

    if (strcmp(logf[pl].logformat, "multi-line-regex") == 0 &&
            !logf[pl].multiline_regex) {
        merror("%s: ERROR: 'multi-line-regex' log_format requires "
               "<multiline_regex>.", __local_name);
        return (OS_INVALID);
    }

    /* Missing file */
    if (!logf[pl].file) {
        merror(MISS_FILE, __local_name);
        return (OS_INVALID);
    }

    /* Verify a valid event log config */
    if (strcmp(logf[pl].logformat, EVENTLOG) == 0) {
        if ((strcmp(logf[pl].file, "Application") != 0) &&
                (strcmp(logf[pl].file, "System") != 0) &&
                (strcmp(logf[pl].file, "Security") != 0)) {
            /* Invalid event log */
            merror(NSTD_EVTLOG, __local_name, logf[pl].file);
            return (0);
        }
    }

    if ((strcmp(logf[pl].logformat, "command") == 0) ||
            (strcmp(logf[pl].logformat, "full_command") == 0)) {
        if (!logf[pl].command) {
            merror("%s: ERROR: Missing 'command' argument. "
                   "This option will be ignored.", __local_name);
        }
    }

    return (0);
}

