/*
 * Regression test for native JSON log ingestion (<log_format>json</log_format>)
 * and the JSON_Decoder analysisd plugin.
 *
 * Build (from src/ after make TARGET=server USE_MAGIC=no ossec-analysisd ossec-logcollector):
 *   make -f tests/regressions/Makefile issue_json_log_decoder
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "shared.h"
#include "logcollector/logcollector.h"
#include "analysisd/eventinfo.h"
#include "analysisd/config.h"
#include "analysisd/decoders/plugin_decoders.h"
#include "analysisd/format/to_json.h"

/* Globals expected by analysisd / logcollector objects */
_Config Config;
OSDecoderInfo *NULL_Decoder;
long int __crt_ftell = 0;

int logr_queue = 0;
int accept_manager_commands = 0;
logreader *logff = NULL;
logreader_config gl_config;

static int failures = 0;

#define CHECK(cond, msg) do { \
        if (cond) { printf("  ok:   %s\n", msg); } \
        else { printf("  FAIL: %s\n", msg); failures++; } \
    } while (0)

/* Capture SendMSG calls from read_json() */
#define MAX_CAPTURED 16
static char captured_msgs[MAX_CAPTURED][OS_MAXSTR + 1];
static int captured_count = 0;
static int send_fail_once = 0;
static int startmq_calls = 0;

int SendMSG(int queue, const char *message, const char *locmsg, char loc)
{
    (void)queue;
    (void)locmsg;
    (void)loc;
    if (send_fail_once > 0) {
        send_fail_once--;
        return -1;
    }
    if (captured_count < MAX_CAPTURED) {
        snprintf(captured_msgs[captured_count], OS_MAXSTR + 1, "%s", message);
        captured_count++;
    }
    return 0;
}

int StartMQ(const char *path, short int type)
{
    (void)path;
    (void)type;
    startmq_calls++;
    return 1;
}

static void test_json_decoder_fields(void)
{
    Eventinfo *lf;
    OSDecoderInfo dec;
    RuleInfo rule;
    char *expanded;
    char *json_out;

    printf("json_decoder_fields:\n");
    Config.decoder_order_size = 64;
    memset(&dec, 0, sizeof(dec));
    dec.name = "json";

    os_calloc(1, sizeof(Eventinfo), lf);
    os_calloc(Config.decoder_order_size, sizeof(char *), lf->fields);
    lf->decoder_info = &dec;
    lf->full_log = strdup(
        "  {\"srcip\":\"198.51.100.10\",\"user\":\"alice\\n\\nextra\",\"srcport\":44321,"
        "\"action\":\"allow\",\"Status\":\"failed\",\"command\":\"whoami\","
        "\"rule\":\"app-rule\",\"location\":\"app-loc\","
        "\"\":{\"srcip\":\"192.0.2.99\"},"
        "\"aws\":{\"region\":\"us-east-1\",\"ok\":true,"
        "\"retries\":3,\"ratio\":1.2345678901234567,\"note\":null},"
        "\"tags\":[\"web\",\"prod\",42],\"srcip\":\"203.0.113.5\","
        "\"aws\":{\"region\":\"eu-west-1\"}}"
    );
    lf->log = lf->full_log;
    lf->location = strdup("agent1->/var/log/app.json");
    lf->hostname = strdup("agent1");
    lf->flags |= EF_FREE_HNAME;

    JSON_Decoder_Exec(lf);

    CHECK(lf->srcip && strcmp(lf->srcip, "203.0.113.5") == 0,
          "static srcip decoded, duplicate key overwrites, and empty-key subtree ignored");
    CHECK(lf->dstuser && strcmp(lf->dstuser, "alice  extra") == 0,
          "user alias maps to dstuser with newlines sanitized to spaces");
    CHECK(lf->srcport && strcmp(lf->srcport, "44321") == 0,
          "integer number formatted cleanly");
    CHECK(lf->action && strcmp(lf->action, "allow") == 0,
          "static action decoded");
    CHECK(lf->status && strcmp(lf->status, "failed") == 0 &&
          EventFieldByName(lf, "Status") &&
          strcmp(EventFieldByName(lf, "Status"), "failed") == 0,
          "case-insensitive reserved key Status maps to lf->status and resolves");
    CHECK(lf->command && strcmp(lf->command, "whoami") == 0 &&
          EventFieldByName(lf, "command") &&
          strcmp(EventFieldByName(lf, "command"), "whoami") == 0,
          "command maps to lf->command and resolves via EventFieldByName");

    CHECK(EventFieldByName(lf, "aws.region") &&
          strcmp(EventFieldByName(lf, "aws.region"), "eu-west-1") == 0,
          "nested object flattened with '.' and duplicate nested key overwrites");
    CHECK(EventFieldByName(lf, "aws.ok") &&
          strcmp(EventFieldByName(lf, "aws.ok"), "true") == 0,
          "boolean true flattened");
    CHECK(EventFieldByName(lf, "aws.retries") &&
          strcmp(EventFieldByName(lf, "aws.retries"), "3") == 0,
          "nested integer flattened");
    CHECK(EventFieldByName(lf, "aws.ratio") &&
          strcmp(EventFieldByName(lf, "aws.ratio"), "1.2345678901234567") == 0,
          "nested double preserves full round-trip precision");
    CHECK(EventFieldByName(lf, "aws.note") &&
          strcmp(EventFieldByName(lf, "aws.note"), "null") == 0,
          "null value flattened");
    CHECK(EventFieldByName(lf, "tags") &&
          strcmp(EventFieldByName(lf, "tags"), "web,prod,42") == 0,
          "scalar array joined with commas");

    /* Verify $(field) rule description expansion works with JSON dynamic & static fields */
    memset(&rule, 0, sizeof(rule));
    rule.sigid = 100100;
    rule.level = 5;
    rule.comment = "User $(dstuser) cmd=$(command) status=$(Status) from $(srcip) in $(aws.region) tags=$(tags)";
    lf->generated_rule = &rule;
    EventExpandComment(lf);
    expanded = lf->comment;
    CHECK(expanded && strcmp(expanded,
          "User alice  extra cmd=whoami status=failed from 203.0.113.5 in eu-west-1 tags=web,prod,42") == 0,
          "$(field) rule description expands JSON static, command, case-insensitive, and dynamic fields");

    /* Verify alerts.json includes dynamic fields and isolates colliding metadata keys */
    json_out = Eventinfo_to_jsonstr(lf);
    CHECK(json_out && strstr(json_out, "\"aws.region\":\"eu-west-1\"") != NULL &&
          strstr(json_out, "\"tags\":\"web,prod,42\"") != NULL,
          "Eventinfo_to_jsonstr emits JSON decoder dynamic fields");
    CHECK(json_out && strstr(json_out, "\"extra_fields\":{\"rule\":\"app-rule\",\"location\":\"app-loc\"}") != NULL &&
          strstr(json_out, "\"location\":\"agent1->/var/log/app.json\"") != NULL &&
          strstr(json_out, "\"rule\":{") != NULL,
          "colliding rule/location keys placed in extra_fields without shadowing trusted metadata");
    free(json_out);

    Free_Eventinfo(lf);
}

static void test_json_decoder_safety(void)
{
    Eventinfo *lf;
    OSDecoderInfo dec;
    char deep[512];
    size_t pos = 0;
    int i;

    printf("json_decoder_safety:\n");
    Config.decoder_order_size = 4;
    memset(&dec, 0, sizeof(dec));
    dec.name = "json";

    /* Non-object / invalid JSON */
    os_calloc(1, sizeof(Eventinfo), lf);
    os_calloc(Config.decoder_order_size, sizeof(char *), lf->fields);
    lf->decoder_info = &dec;
    lf->full_log = strdup("[1,2,3]");
    lf->log = lf->full_log;
    JSON_Decoder_Exec(lf);
    CHECK(lf->field_names == NULL, "JSON array at top level is ignored");
    Free_Eventinfo(lf);

    os_calloc(1, sizeof(Eventinfo), lf);
    os_calloc(Config.decoder_order_size, sizeof(char *), lf->fields);
    lf->decoder_info = &dec;
    lf->full_log = strdup("{\"broken\": ");
    lf->log = lf->full_log;
    JSON_Decoder_Exec(lf);
    CHECK(lf->field_names == NULL, "malformed JSON is ignored safely");
    Free_Eventinfo(lf);

    /* Trailing garbage after JSON object must be rejected */
    os_calloc(1, sizeof(Eventinfo), lf);
    os_calloc(Config.decoder_order_size, sizeof(char *), lf->fields);
    lf->decoder_info = &dec;
    lf->full_log = strdup("{\"action\":\"allow\"}garbage");
    lf->log = lf->full_log;
    JSON_Decoder_Exec(lf);
    CHECK(lf->action == NULL, "trailing garbage after JSON object is rejected");
    Free_Eventinfo(lf);

    /* Field count cap */
    os_calloc(1, sizeof(Eventinfo), lf);
    os_calloc(Config.decoder_order_size, sizeof(char *), lf->fields);
    lf->decoder_info = &dec;
    lf->full_log = strdup("{\"k1\":\"v1\",\"k2\":\"v2\",\"k3\":\"v3\",\"k4\":\"v4\",\"k5\":\"v5\"}");
    lf->log = lf->full_log;
    JSON_Decoder_Exec(lf);
    CHECK(EventFieldByName(lf, "k4") != NULL && EventFieldByName(lf, "k5") == NULL,
          "decoder_order_size caps dynamic fields without overflow");
    Free_Eventinfo(lf);

    /* Deep nesting capped without crashing */
    for (i = 0; i < 50; i++) {
        pos += (size_t)snprintf(deep + pos, sizeof(deep) - pos, "{\"a\":");
    }
    pos += (size_t)snprintf(deep + pos, sizeof(deep) - pos, "\"leaf\"");
    for (i = 0; i < 50; i++) {
        pos += (size_t)snprintf(deep + pos, sizeof(deep) - pos, "}");
    }
    os_calloc(1, sizeof(Eventinfo), lf);
    os_calloc(Config.decoder_order_size, sizeof(char *), lf->fields);
    lf->decoder_info = &dec;
    lf->full_log = strdup(deep);
    lf->log = lf->full_log;
    JSON_Decoder_Exec(lf);
    CHECK(1, "deeply nested JSON (>32 levels) handled without crash");
    Free_Eventinfo(lf);
}

static void test_read_json_logcollector(void)
{
    char tmppath[] = "/tmp/ossec-read-json-XXXXXX";
    int fd;
    FILE *wfp;
    int rc = 0;
    logreader readers[2];

    printf("read_json_logcollector:\n");
    fd = mkstemp(tmppath);
    CHECK(fd >= 0, "created temp json log file");
    if (fd < 0) {
        return;
    }

    wfp = fdopen(fd, "w");
    fputs("  {\"event\":\"login\",\"id\":9007199254740993}  \r\n", wfp);
    fputs("\n", wfp);
    fputs("not a json line\n", wfp);
    fputs("{\"event\":\"login\"} trailing_garbage\n", wfp);
    fputs("[1, 2, 3]\n", wfp);
    fputs("{\"event\":\"partial\"", wfp); /* no trailing newline yet */
    fflush(wfp);

    memset(readers, 0, sizeof(readers));
    readers[0].file = tmppath;
    readers[0].logformat = "json";
    readers[0].fp = fopen(tmppath, "r");
    logff = readers;
    captured_count = 0;
    send_fail_once = 1;
    startmq_calls = 0;

    logr_begin_read();
    read_json(0, &rc, 0);

    CHECK(startmq_calls == 1, "SendMSG failure triggers StartMQ reconnect");
    CHECK(captured_count == 1, "retried and forwarded 1 complete JSON object (skipped blank/invalid/garbage/array/partial)");
    CHECK(captured_count == 1 &&
          strcmp(captured_msgs[0], "{\"event\":\"login\",\"id\":9007199254740993}") == 0,
          "original validated line forwarded verbatim preserving 64-bit integer");

    /* Finish the partial line */
    fputs(",\"done\":true}\n", wfp);
    fflush(wfp);
    clearerr(readers[0].fp);

    logr_begin_read();
    read_json(0, &rc, 0);
    CHECK(captured_count == 2, "partial JSON line forwarded once newline written");
    CHECK(captured_count == 2 &&
          strcmp(captured_msgs[1], "{\"event\":\"partial\",\"done\":true}") == 0,
          "completed partial JSON line matches expected object");

    fclose(readers[0].fp);
    fclose(wfp);
    unlink(tmppath);
}

int main(void)
{
    test_json_decoder_fields();
    test_json_decoder_safety();
    test_read_json_logcollector();

    if (failures != 0) {
        printf("%d failure(s)\n", failures);
        return 1;
    }
    printf("all checks passed\n");
    return 0;
}
