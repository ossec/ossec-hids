/* Regression: the SonicWall plugin decoder must decode inside a decode
 * worker of ossec-analysisd, i.e. with a regex_matching installed as the
 * thread match (DecodeEvent does that). There OSRegex_Execute() stores the
 * captures in the thread match, not in the OSRegex; the plugin used to read
 * the OSRegex and decoded nothing. It also used to write the event type into
 * the shared decoder entry, so events in flight overwrote each other's type.
 *
 * ossec-logtest runs DecodeEvent with no thread match and cannot show this.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "shared.h"
#include "os_regex/os_regex.h"
#include "eventinfo.h"
#include "decoders/plugin_decoders.h"

static const char *login_line =
    "Jan  3 13:45:36 192.168.5.1 id=firewall sn=000SERIAL time=\"2007-01-03 14:48:07\" fw=1.1.1.1 pri=1 c=16 m=30 "
    "msg=\"Administrator login denied due to bad credentials\" n=7 src=2.2.2.2:36701:WAN dst=1.1.1.1:50000:WAN";

static const char *opened_line =
    "Jan  3 13:45:36 192.168.5.1 id=firewall sn=000SERIAL time=\"2007-01-03 14:48:06\" fw=1.1.1.1 pri=6 c=262144 m=98 "
    "msg=\"Connection Opened\" n=23419 src=2.2.2.2:36701:WAN dst=1.1.1.1:50000:WAN proto=tcp/50000";

static int failures = 0;

#define CHECK(cond, what) \
    do { \
        if (cond) { \
            printf("  ok   %s\n", what); \
        } else { \
            printf("  FAIL %s\n", what); \
            failures++; \
        } \
    } while (0)

static int str_is(const char *s, const char *expected)
{
    return s && strcmp(s, expected) == 0;
}

static void decode(Eventinfo *lf, OSDecoderInfo *decoder, const char *line)
{
    memset(lf, 0, sizeof(*lf));
    lf->log = (char *)line;
    lf->decoder_info = decoder;
    SonicWall_Decoder_Exec(lf);
}

static void release(Eventinfo *lf)
{
    free(lf->status);
    free(lf->id);
    free(lf->srcip);
    free(lf->srcport);
    free(lf->dstip);
    free(lf->dstport);
    free(lf->protocol);
    free(lf->action);
    free(lf->url);
}

static void run(const char *label, regex_matching *match)
{
    OSDecoderInfo decoder;
    Eventinfo login;
    Eventinfo opened;

    memset(&decoder, 0, sizeof(decoder));
    decoder.name = (char *)"sonicwall";
    decoder.id = 42;
    decoder.type = FIREWALL;

    printf("%s\n", label);

    /* What DecodeEvent installs for a decode worker (NULL in logtest) */
    os_regex_set_thread_match(match);

    decode(&login, &decoder, login_line);
    CHECK(str_is(login.status, "1"), "login: status from the first regex");
    CHECK(str_is(login.id, "30"), "login: id from the first regex");
    CHECK(str_is(login.srcip, "2.2.2.2") && str_is(login.srcport, "36701"),
          "login: srcip/srcport from the second regex");
    CHECK(str_is(login.dstip, "1.1.1.1") && str_is(login.dstport, "50000"),
          "login: dstip/dstport from the second regex");
    CHECK(login.decoder_info && login.decoder_info->type == SYSLOG, "login: event type is SYSLOG");
    CHECK(login.decoder_info && login.decoder_info->id == decoder.id, "login: decoder id kept");

    decode(&opened, &decoder, opened_line);
    CHECK(str_is(opened.id, "98") && str_is(opened.action, "pass"), "opened: id and action");
    CHECK(str_is(opened.protocol, "tcp"), "opened: protocol");
    CHECK(opened.decoder_info && opened.decoder_info->type == FIREWALL, "opened: event type is FIREWALL");

    /* The type of an event already decoded and the shared entry are untouched */
    CHECK(login.decoder_info && login.decoder_info->type == SYSLOG, "login: type not overwritten by the next event");
    CHECK(decoder.type == FIREWALL, "shared decoder entry: type untouched");

    os_regex_set_thread_match(NULL);
    regex_matching_clear(match);
    release(&login);
    release(&opened);
}

int main(void)
{
    regex_matching match;

    memset(&match, 0, sizeof(match));

    SonicWall_Decoder_Init();

    run("decode worker (thread match installed)", &match);
    run("ossec-logtest (no thread match)", NULL);

    regex_matching_free_match_data(&match);

    if (failures) {
        printf("FAIL: sonicwall_thread_match (%d)\n", failures);
        return 1;
    }

    printf("PASS: sonicwall_thread_match\n");
    return 0;
}
