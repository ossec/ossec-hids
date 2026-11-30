/*
 * OS_BackupAgentInfo() (manage_agents -F / OSSEC_REMOVE_DUPLICATED, as root)
 * must link the agent's state files into the directory it has just made in
 * backup/agents, and not into whatever has that name afterwards.
 * backup/agents belongs to the ossec user, who can exchange the new directory
 * for a symlink (e.g. to active-response/bin) between mkdir() and link().
 *
 * This regression wraps mkdir() so that, right after the backup directory is
 * made, it is moved aside and a symlink to a "trap" directory takes its name.
 * If the production code still links by path name, the agent's files show up
 * in the trap and the test fails.
 *
 * Compiled with -DDEFAULTDIR=\".\" so the harness can chdir into a temp tree.
 *
 * Build (from src/, Linux):
 *   make -f tests/regressions/Makefile issue_backup_agent_dir_swap
 */

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "shared.h"
#include "addagent/manage_agents.h"

#define FAKE_KEY "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
#define BACKUP_PREFIX "./backup/agents/"
#define MOVED_DIR "backup/agents/moved-aside"

int restart_necessary;

static int g_swap;
static int g_swapped;

int __real_mkdir(const char *path, mode_t mode);

int __wrap_mkdir(const char *path, mode_t mode)
{
    int rc = __real_mkdir(path, mode);

    if (rc == 0 && g_swap &&
            strncmp(path, BACKUP_PREFIX, strlen(BACKUP_PREFIX)) == 0) {
        /* What the ossec user does with renameat2(RENAME_EXCHANGE). */
        if (rename(path, MOVED_DIR) != 0 || symlink("../../trap", path) != 0) {
            fprintf(stderr, "FAIL: swap of '%s': %s\n", path, strerror(errno));
            exit(1);
        }
        g_swapped = 1;
    }
    return rc;
}

static void write_file(const char *path, const char *content)
{
    FILE *fp = fopen(path, "w");

    if (!fp) {
        fprintf(stderr, "FAIL: fopen %s: %s\n", path, strerror(errno));
        exit(1);
    }
    fputs(content, fp);
    fclose(fp);
}

static void add_agent_files(const char *name, const char *ip)
{
    char path[512];

    snprintf(path, sizeof(path), "queue/agent-info/%s-%s", name, ip);
    write_file(path, "info\n");
    snprintf(path, sizeof(path), "queue/syscheck/(%s) %s->syscheck", name, ip);
    write_file(path, "db\n");
    snprintf(path, sizeof(path), "queue/syscheck/.(%s) %s->syscheck.cpt", name, ip);
    write_file(path, "cpt\n");
    snprintf(path, sizeof(path), "queue/syscheck/(%s) %s->syscheck-registry", name, ip);
    write_file(path, "db\n");
    snprintf(path, sizeof(path), "queue/syscheck/.(%s) %s->syscheck-registry.cpt", name, ip);
    write_file(path, "cpt\n");
    snprintf(path, sizeof(path), "queue/rootcheck/(%s) %s->rootcheck", name, ip);
    write_file(path, "db\n");
}

/* Number of entries in a directory, or -1. */
static int count_entries(const char *path)
{
    DIR *dp = opendir(path);
    struct dirent *entry;
    int n = 0;

    if (!dp) {
        return (-1);
    }
    while ((entry = readdir(dp)) != NULL) {
        if (strcmp(entry->d_name, ".") != 0 && strcmp(entry->d_name, "..") != 0) {
            n++;
        }
    }
    closedir(dp);
    return (n);
}

/* Entries in the single "<name>-<ip>-<timestamp>" directory of backup/agents. */
static int count_backed_up(const char *name)
{
    DIR *dp = opendir("backup/agents");
    struct dirent *entry;
    char path[512];
    int n = -1;

    if (!dp) {
        return (-1);
    }
    while ((entry = readdir(dp)) != NULL) {
        if (strncmp(entry->d_name, name, strlen(name)) == 0) {
            snprintf(path, sizeof(path), "backup/agents/%s", entry->d_name);
            n = count_entries(path);
        }
    }
    closedir(dp);
    return (n);
}

int main(void)
{
    char tmpdir[] = "/tmp/ossec-backup-swap-XXXXXX";
    char cmd[128];
    int failed = 0;
    int n;

    printf("=== OS_BackupAgentInfo: backup directory swapped for a symlink ===\n");

    if (!mkdtemp(tmpdir) || chdir(tmpdir) != 0) {
        fprintf(stderr, "FAIL: temp dir: %s\n", strerror(errno));
        return (1);
    }
    if (__real_mkdir("backup", 0750) || __real_mkdir("backup/agents", 0750) ||
            __real_mkdir("queue", 0750) || __real_mkdir("queue/agent-info", 0750) ||
            __real_mkdir("queue/syscheck", 0750) ||
            __real_mkdir("queue/rootcheck", 0750) || __real_mkdir("trap", 0750)) {
        fprintf(stderr, "FAIL: fixture dirs: %s\n", strerror(errno));
        return (1);
    }
    write_file("client.keys",
               "001 web01 10.0.0.7 " FAKE_KEY "\n"
               "002 web02 10.0.0.8 " FAKE_KEY "\n");
    add_agent_files("web01", "10.0.0.7");
    add_agent_files("web02", "10.0.0.8");

    /* Undisturbed: all six files are backed up. */
    OS_BackupAgentInfo("001");
    n = count_backed_up("web01-10.0.0.7-");
    if (n != 6) {
        printf("  FAIL: %d of 6 files in the backup of web01\n", n);
        failed = 1;
    } else {
        printf("  ok: 6 files in the backup of web01\n");
    }

    /* Swapped right after mkdir(): nothing may go through the symlink. */
    g_swap = 1;
    OS_BackupAgentInfo("002");
    g_swap = 0;
    n = count_entries("trap");
    if (!g_swapped) {
        printf("  FAIL: the backup directory of web02 was never made\n");
        failed = 1;
    } else if (n != 0) {
        printf("  FAIL: %d file(s) linked through the symlink\n", n);
        failed = 1;
    } else {
        printf("  ok: nothing linked through the symlink\n");
    }

    if (chdir("/") == 0) {
        snprintf(cmd, sizeof(cmd), "rm -rf '%s'", tmpdir);
        (void)system(cmd);
    }

    if (failed) {
        printf("\nFAIL: issue_backup_agent_dir_swap\n");
        return (1);
    }

    printf("\nPASS: issue_backup_agent_dir_swap\n");
    return (0);
}
