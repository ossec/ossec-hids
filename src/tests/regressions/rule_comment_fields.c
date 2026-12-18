/* Copyright (C) 2026 Atomicorp, Inc.
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 *
 * $(field) in a rule description is filled from the event. The rule
 * template itself is left unchanged.
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "shared.h"
#include "analysisd/eventinfo.h"
#include "analysisd/config.h"

_Config Config;
OSDecoderInfo *NULL_Decoder;

static int failures;

static void expect_str(const char *label, const char *got, const char *want)
{
    if (got == NULL && want == NULL) {
        printf("OK: %s\n", label);
        return;
    }
    if (got == NULL || want == NULL || strcmp(got, want) != 0) {
        fprintf(stderr, "FAIL: %s: got '%s' want '%s'\n",
                label,
                got ? got : "(null)",
                want ? want : "(null)");
        failures++;
        return;
    }
    printf("OK: %s\n", label);
}

static Eventinfo *new_event(void)
{
    Eventinfo *lf = calloc(1, sizeof(Eventinfo));

    if (!lf) {
        fprintf(stderr, "FAIL: calloc event\n");
        exit(1);
    }
    lf->fields = calloc(Config.decoder_order_size, sizeof(char *));
    if (!lf->fields) {
        fprintf(stderr, "FAIL: calloc fields\n");
        exit(1);
    }
    return lf;
}

int main(void)
{
    Eventinfo *lf;
    OSDecoderInfo dec;
    RuleInfo rule;
    char *expanded;
    char *huge;
    const char *saved;

    printf("=== rule description field fill ===\n");

    memset(&Config, 0, sizeof(Config));
    Config.decoder_order_size = 4;
    memset(&dec, 0, sizeof(dec));
    memset(&rule, 0, sizeof(rule));

    lf = new_event();
    lf->srcip = "10.0.0.1";
    lf->dstuser = "alice";
    lf->srcuser = "bob";
    lf->data = "payload";
    lf->systemname = "web01";
    lf->filename = "/etc/passwd";
    lf->decoder_info = &dec;
    dec.fields = calloc(Config.decoder_order_size, sizeof(char *));
    dec.fields[0] = "script";
    dec.fields[1] = "srcip";
    lf->fields[0] = strdup("host-deny.sh");
    lf->fields[1] = strdup("from-dynamic");
    lf->generated_rule = &rule;

    expect_str("user is dstuser", EventFieldByName(lf, "user"), "alice");
    expect_str("srcuser stays distinct", EventFieldByName(lf, "srcuser"), "bob");
    expect_str("SrcIP case", EventFieldByName(lf, "SrcIP"), "10.0.0.1");
    expect_str("extra_data alias", EventFieldByName(lf, "extra_data"), "payload");
    expect_str("system_name", EventFieldByName(lf, "system_name"), "web01");
    expect_str("filename", EventFieldByName(lf, "filename"), "/etc/passwd");
    expect_str("dynamic field", EventFieldByName(lf, "script"), "host-deny.sh");
    expect_str("static srcip wins over dynamic", EventFieldByName(lf, "srcip"), "10.0.0.1");

    lf->srcip = NULL;
    expect_str("missing static does not use dynamic of the same name",
               EventFieldByName(lf, "srcip"), NULL);
    lf->srcip = "10.0.0.1";

    rule.comment = "Failed password for $(user) from $(srcip)";
    saved = rule.comment;
    expanded = ExpandRuleComment(lf, rule.comment);
    expect_str("static fields filled",
               expanded, "Failed password for alice from 10.0.0.1");
    free(expanded);
    expect_str("template pointer unchanged", rule.comment, saved);

    expanded = ExpandRuleComment(lf, "no tokens here");
    expect_str("no tokens", expanded, NULL);

    expanded = ExpandRuleComment(lf, "still $(missing) only");
    expect_str("unknown only keeps template", expanded, NULL);

    expanded = ExpandRuleComment(lf, "User $(user) did $(missing) from $(srcip)");
    expect_str("unknown name left literal",
               expanded, "User alice did $(missing) from 10.0.0.1");
    free(expanded);

    expanded = ExpandRuleComment(lf, "Blocked by $(script)");
    expect_str("dynamic name", expanded, "Blocked by host-deny.sh");
    free(expanded);

    lf->srcip = "$(dstuser)";
    expanded = ExpandRuleComment(lf, "ip=$(srcip)");
    expect_str("value is not scanned again", expanded, "ip=$(dstuser)");
    free(expanded);
    lf->srcip = "10.0.0.1";

    expanded = ExpandRuleComment(lf, "$$(srcip)");
    expect_str("leading dollar stays", expanded, "$10.0.0.1");
    free(expanded);

    expanded = ExpandRuleComment(lf, "$(srcip)$(user)");
    expect_str("adjacent tokens", expanded, "10.0.0.1alice");
    free(expanded);

    lf->srcip = "10.0.0.1\n\nnext";
    expanded = ExpandRuleComment(lf, "from $(srcip)");
    expect_str("newline in a field stays on one line",
               expanded, "from 10.0.0.1  next");
    free(expanded);
    lf->srcip = "\r\n";
    expanded = ExpandRuleComment(lf, "x$(srcip)y");
    expect_str("CRLF in a field becomes spaces", expanded, "x  y");
    free(expanded);
    lf->srcip = "10.0.0.1";

    lf->dstuser = "";
    expanded = ExpandRuleComment(lf, "user=$(user).");
    expect_str("empty value is a fill", expanded, "user=.");
    free(expanded);
    lf->dstuser = "alice";

    expanded = ExpandRuleComment(lf, "tail $(srcip");
    expect_str("unclosed token", expanded, NULL);

    expanded = ExpandRuleComment(lf, "$(user) and $(src");
    expect_str("fill then unclosed tail", expanded, "alice and $(src");
    free(expanded);

    huge = malloc(OS_MAXSTR + 64);
    if (!huge) {
        fprintf(stderr, "FAIL: malloc huge\n");
        return 1;
    }
    memset(huge, 'a', OS_MAXSTR);
    memcpy(huge + OS_MAXSTR - 4, "$(srcip)", 8);
    huge[OS_MAXSTR + 4] = '\0';
    expanded = ExpandRuleComment(lf, huge);
    expect_str("does not fit", expanded, NULL);
    free(huge);

    rule.comment = "Failed password for $(user) from $(srcip)";
    EventExpandComment(lf);
    expect_str("event holds the fill",
               lf->comment, "Failed password for alice from 10.0.0.1");
    expect_str("print prefers the fill",
               EventRuleComment(lf), "Failed password for alice from 10.0.0.1");
    expect_str("template text unchanged",
               rule.comment, "Failed password for $(user) from $(srcip)");

    rule.comment = "static text";
    EventExpandComment(lf);
    expect_str("refill with no tokens clears the copy", lf->comment, NULL);
    expect_str("print falls back to template", EventRuleComment(lf), "static text");

    rule.comment = "user $(user)";
    EventExpandComment(lf);
    expect_str("fill before zero", lf->comment, "user alice");
    Zero_Eventinfo(lf);
    expect_str("zero drops the fill", lf->comment, NULL);
    /* Zero freed the dynamic values and left the slots dangling. Static
     * members were literals and were cleared without a free. */
    {
        int i;

        for (i = 0; i < (int)Config.decoder_order_size; i++) {
            lf->fields[i] = NULL;
        }
    }
    free(lf->fields);
    free(lf);

    lf = new_event();
    lf->dstuser = strdup("alice");
    lf->fields[0] = strdup("host-deny.sh");
    lf->decoder_info = &dec;
    lf->generated_rule = &rule;
    rule.comment = "$(user) via $(script)";
    EventExpandComment(lf);
    expect_str("fill before free", lf->comment, "alice via host-deny.sh");
    Free_Eventinfo(lf);
    free(dec.fields);

    if (failures) {
        fprintf(stderr, "FAIL: %d check(s)\n", failures);
        return 1;
    }
    printf("PASS\n");
    return 0;
}
