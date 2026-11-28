/*
 * Regression test for ANT-2026-AIQ4HKMV:
 * Out-of-bounds read in Read_Localfile when a block has two wildcard locations.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <assert.h>

#include "os_xml/os_xml.h"
#include "config/config.h"
#include "config/localfile-config.h"

const char *__local_name __attribute__((weak)) = "issue-localfile-multi-wildcard";

int main(void)
{
    char dir[] = "/tmp/aiq4-XXXXXX";
    char pattern1[256];
    char pattern2[256];
    char path[256];
    const char *names[] = {"access.log", "debug.log", "error.log"};
    xml_node loc1, loc2, format;
    xml_node *nodes[4];
    logreader_config cfg;
    int i;
    FILE *fp;

    if (!mkdtemp(dir)) {
        perror("mkdtemp");
        return 1;
    }

    for (i = 0; i < 3; i++) {
        snprintf(path, sizeof(path), "%s/%s", dir, names[i]);
        fp = fopen(path, "w");
        assert(fp != NULL);
        fputs("log line\n", fp);
        fclose(fp);
    }

    snprintf(pattern1, sizeof(pattern1), "%s/*.log", dir);
    snprintf(pattern2, sizeof(pattern2), "%s/a*.log", dir);

    memset(&loc1, 0, sizeof(loc1));
    memset(&loc2, 0, sizeof(loc2));
    memset(&format, 0, sizeof(format));

    loc1.element = "location";
    loc1.content = pattern1;
    loc2.element = "location";
    loc2.content = pattern2;
    format.element = "log_format";
    format.content = "syslog";

    nodes[0] = &loc1;
    nodes[1] = &loc2;
    nodes[2] = &format;
    nodes[3] = NULL;

    memset(&cfg, 0, sizeof(cfg));
    cfg.max_wildcard_files = 100;

    int res = Read_Localfile(nodes, &cfg, NULL);
    assert(res == 0);

    /* Count files added */
    int count = 0;
    while (cfg.config && cfg.config[count].file) {
        printf("Configured file [%d]: %s\n", count, cfg.config[count].file);
        count++;
    }

    /* Pattern 1 matches 3 files, Pattern 2 matches 1 file -> total 4 files */
    assert(count == 4);

    /* Cleanup */
    if (cfg.config) {
        for (i = 0; cfg.config[i].file; i++) {
            free(cfg.config[i].file);
            free(cfg.config[i].ffile);
            free(cfg.config[i].logformat);
        }
        free(cfg.config);
    }

    for (i = 0; i < 3; i++) {
        snprintf(path, sizeof(path), "%s/%s", dir, names[i]);
        unlink(path);
    }
    rmdir(dir);

    printf("PASS: issue_localfile_multi_wildcard\n");
    return 0;
}
