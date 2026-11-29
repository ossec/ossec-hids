/*
 * Regression: Read_Localfile keeps glob-matched filenames with '%' literal
 *
 * ANT-2026-XGBEMX7H
 *
 * The Unix wildcard branch of Read_Localfile() treated every path glob()
 * returned that contains '%' as a strftime() template and set ffile.
 * File names like "100%.log" should be kept literal without strftime processing.
 *
 * Build (from src/):
 *   make -f tests/regressions/Makefile issue_xgbemx7h_glob_percent
 *
 * Run:
 *   ./issue_xgbemx7h_glob_percent
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <assert.h>

#include "os_xml/os_xml.h"
#include "config/config.h"
#include "config/localfile-config.h"

const char *__local_name __attribute__((weak)) = "issue_xgbemx7h_glob_percent";

static int failures = 0;

static void expect(int cond, const char *msg)
{
    if (cond) {
        printf("  ok:   %s\n", msg);
    } else {
        printf("  FAIL: %s\n", msg);
        failures++;
    }
}

int main(void)
{
    char dir[] = "/tmp/xgbe-XXXXXX";
    char pattern[256];
    char path[256];
    const char *names[] = {"normal.log", "100%.log"};
    xml_node loc, format;
    xml_node *nodes[3];
    logreader_config cfg;
    int i;
    FILE *fp;

    printf("Read_Localfile glob with literal '%%' in filename\n");

    if (!mkdtemp(dir)) {
        perror("mkdtemp");
        return 1;
    }

    for (i = 0; i < 2; i++) {
        snprintf(path, sizeof(path), "%s/%s", dir, names[i]);
        fp = fopen(path, "w");
        assert(fp != NULL);
        fputs("log line\n", fp);
        fclose(fp);
    }

    snprintf(pattern, sizeof(pattern), "%s/*.log", dir);

    memset(&loc, 0, sizeof(loc));
    memset(&format, 0, sizeof(format));

    loc.element = "location";
    loc.content = pattern;
    format.element = "log_format";
    format.content = "syslog";

    nodes[0] = &loc;
    nodes[1] = &format;
    nodes[2] = NULL;

    memset(&cfg, 0, sizeof(cfg));
    cfg.max_wildcard_files = 100;

    int res = Read_Localfile(nodes, &cfg, NULL);
    expect(res == 0, "Read_Localfile succeeded with 100%.log in wildcard dir");

    int found_percent = 0;
    int count = 0;
    while (cfg.config && cfg.config[count].file) {
        if (strstr(cfg.config[count].file, "100%.log") != NULL) {
            found_percent = 1;
            expect(cfg.config[count].ffile == NULL,
                   "100%.log has ffile == NULL (not processed as strftime template)");
        }
        count++;
    }

    expect(count == 2, "Found both matched log files");
    expect(found_percent == 1, "Found 100%.log in configuration");

    if (cfg.config) {
        for (i = 0; cfg.config[i].file; i++) {
            free(cfg.config[i].file);
            free(cfg.config[i].ffile);
            free(cfg.config[i].logformat);
        }
        free(cfg.config);
    }

    for (i = 0; i < 2; i++) {
        snprintf(path, sizeof(path), "%s/%s", dir, names[i]);
        unlink(path);
    }
    rmdir(dir);

    if (failures) {
        printf("FAIL: %d check(s) failed\n", failures);
        return 1;
    }
    printf("ok\n");
    return 0;
}
