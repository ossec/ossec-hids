/*
 * Regression for ANT-2026-7ME0G28I: windows1 and barracuda-svf1 decoder
 * patterns must not backtrack cubically on crafted messages.
 *
 * Loads the concatenated <pcre2> patterns from etc/decoder.xml (same join
 * decode-xml.c uses) and runs them the way OSPcre2_Execute_pcre2_match does
 * (PCRE2_CASELESS), with a match-step budget that the old patterns exceed on
 * the hostile lines while the fixed ones finish cleanly.
 *
 * Build (from src/ after make TARGET=server):
 *   make -f tests/regressions/Makefile issue_7me0g28i_decoder_redos
 *
 * The binary may be launched from src/, the repo root, or elsewhere; path
 * search walks up from cwd (and from argv[0]) for etc/decoder.xml.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <unistd.h>
#include <sys/stat.h>

#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>

/* Below default 10M so a still-vulnerable pattern fails the test quickly. */
#define MATCH_LIMIT 200000

static char *read_file(const char *path, size_t *out_len)
{
    FILE *fp;
    struct stat st;
    char *buf;
    size_t n;

    if (stat(path, &st) != 0 || st.st_size <= 0) {
        return NULL;
    }
    fp = fopen(path, "rb");
    if (!fp) {
        return NULL;
    }
    buf = malloc((size_t)st.st_size + 1);
    if (!buf) {
        fclose(fp);
        return NULL;
    }
    n = fread(buf, 1, (size_t)st.st_size, fp);
    fclose(fp);
    buf[n] = '\0';
    if (out_len) {
        *out_len = n;
    }
    return buf;
}

/* Resolve etc/decoder.xml from cwd or argv0 dir, walking parents. */
static char *find_decoder_xml(const char *argv0, char *found, size_t found_sz)
{
    static const char *rel[] = {
        "etc/decoder.xml",
        "../etc/decoder.xml",
        "../../etc/decoder.xml",
        NULL
    };
    char start[PATH_MAX];
    char dir[PATH_MAX];
    size_t i;
    size_t dlen;
    int depth;
    int n;

    for (i = 0; rel[i]; i++) {
        if (access(rel[i], R_OK) == 0) {
            n = snprintf(found, found_sz, "%s", rel[i]);
            if (n > 0 && (size_t)n < found_sz) {
                return found;
            }
        }
    }

    start[0] = '\0';
    if (argv0 && argv0[0]) {
        if (argv0[0] == '/') {
            n = snprintf(start, sizeof(start), "%s", argv0);
        } else if (getcwd(dir, sizeof(dir))) {
            n = snprintf(start, sizeof(start), "%s/%s", dir, argv0);
        } else {
            n = -1;
        }
        if (n > 0 && (size_t)n < sizeof(start)) {
            char *slash = strrchr(start, '/');
            if (slash) {
                *slash = '\0';
            }
        } else {
            start[0] = '\0';
        }
    }
    if (!start[0] && !getcwd(start, sizeof(start))) {
        return NULL;
    }

    n = snprintf(dir, sizeof(dir), "%s", start);
    if (n < 0 || (size_t)n >= sizeof(dir)) {
        return NULL;
    }
    for (depth = 0; depth < 8; depth++) {
        dlen = strlen(dir);
        if (dlen + sizeof("/etc/decoder.xml") > found_sz) {
            break;
        }
        n = snprintf(found, found_sz, "%s/etc/decoder.xml", dir);
        if (n > 0 && (size_t)n < found_sz && access(found, R_OK) == 0) {
            return found;
        }
        {
            char *slash = strrchr(dir, '/');
            if (!slash || slash == dir) {
                break;
            }
            *slash = '\0';
        }
    }
    return NULL;
}

/* Concatenate consecutive <tag>...</tag> bodies after marker, until a
 * different child or </decoder>. open_tag is e.g. "<pcre2" / "<prematch_pcre2";
 * close_tag is e.g. "</pcre2>" / "</prematch_pcre2>". */
static char *extract_concat_tag(const char *xml, const char *decoder_marker,
                                const char *open_tag, const char *close_tag)
{
    const char *p = strstr(xml, decoder_marker);
    char *out = NULL;
    size_t out_len = 0;
    size_t open_len = strlen(open_tag);
    size_t close_len = strlen(close_tag);

    if (!p) {
        return NULL;
    }
    p = strstr(p, open_tag);
    while (p && strncmp(p, "</decoder>", 10) != 0) {
        const char *gt;
        const char *end;
        size_t piece;

        if (strncmp(p, open_tag, open_len) != 0) {
            if (*p == '<') {
                break;
            }
            p++;
            continue;
        }
        /* Do not treat "<pcre2" as a hit inside "<prematch_pcre2". */
        if (p > xml && ((p[-1] >= 'a' && p[-1] <= 'z') || p[-1] == '_')) {
            p++;
            continue;
        }
        gt = strchr(p, '>');
        if (!gt) {
            break;
        }
        end = strstr(gt + 1, close_tag);
        if (!end) {
            break;
        }
        piece = (size_t)(end - (gt + 1));
        {
            char *nbuf = realloc(out, out_len + piece + 1);
            if (!nbuf) {
                free(out);
                return NULL;
            }
            out = nbuf;
            memcpy(out + out_len, gt + 1, piece);
            out_len += piece;
            out[out_len] = '\0';
        }
        p = end + close_len;
        while (*p == '\n' || *p == '\r' || *p == ' ' || *p == '\t') {
            p++;
        }
    }
    return out;
}

static int run_match(const char *label, const char *pattern, const char *subject,
                     int want_match, int reject_matchlimit,
                     const char *expect_cap1)
{
    int errnum;
    PCRE2_SIZE erroff;
    pcre2_code *re;
    pcre2_match_data *md;
    pcre2_match_context *ctx;
    int rc;

    re = pcre2_compile((PCRE2_SPTR)pattern, PCRE2_ZERO_TERMINATED, PCRE2_CASELESS,
                       &errnum, &erroff, NULL);
    if (!re) {
        printf("FAIL: %s: compile error %d at %zu\n", label, errnum, (size_t)erroff);
        return 1;
    }
    md = pcre2_match_data_create_from_pattern(re, NULL);
    ctx = pcre2_match_context_create(NULL);
    if (!md || !ctx) {
        printf("FAIL: %s: alloc\n", label);
        pcre2_match_data_free(md);
        pcre2_match_context_free(ctx);
        pcre2_code_free(re);
        return 1;
    }
    pcre2_set_match_limit(ctx, MATCH_LIMIT);
    rc = pcre2_match(re, (PCRE2_SPTR)subject, (PCRE2_SIZE)strlen(subject), 0, 0,
                     md, ctx);

    if (reject_matchlimit && rc == PCRE2_ERROR_MATCHLIMIT) {
        printf("FAIL: %s: hit PCRE2_ERROR_MATCHLIMIT (pattern still backtracks)\n",
               label);
        pcre2_match_data_free(md);
        pcre2_match_context_free(ctx);
        pcre2_code_free(re);
        return 1;
    }
    if (want_match && rc <= 0) {
        printf("FAIL: %s: expected match, got %d\n", label, rc);
        pcre2_match_data_free(md);
        pcre2_match_context_free(ctx);
        pcre2_code_free(re);
        return 1;
    }
    if (!want_match && rc > 0) {
        printf("FAIL: %s: expected no match, got %d\n", label, rc);
        pcre2_match_data_free(md);
        pcre2_match_context_free(ctx);
        pcre2_code_free(re);
        return 1;
    }
    if (want_match && expect_cap1 && rc >= 2) {
        PCRE2_SIZE *ov = pcre2_get_ovector_pointer(md);
        size_t len = (size_t)(ov[3] - ov[2]);
        if (len != strlen(expect_cap1) ||
            memcmp(subject + ov[2], expect_cap1, len) != 0) {
            printf("FAIL: %s: capture 1 want '%s', got '%.*s'\n",
                   label, expect_cap1, (int)len, subject + ov[2]);
            pcre2_match_data_free(md);
            pcre2_match_context_free(ctx);
            pcre2_code_free(re);
            return 1;
        }
    }

    pcre2_match_data_free(md);
    pcre2_match_context_free(ctx);
    pcre2_code_free(re);
    printf("ok: %s (rc=%d)\n", label, rc);
    return 0;
}

static char *build_windows_hostile(void)
{
    /* Application: INFORMATION(1): MyApp: bob: CORP: WIN01: + "a : " x 500 */
    const char *prefix =
        "Application: INFORMATION(1): MyApp: bob: CORP: WIN01: ";
    size_t i;
    size_t plen = strlen(prefix);
    char *buf = malloc(plen + 500 * 4 + 1);

    if (!buf) {
        return NULL;
    }
    memcpy(buf, prefix, plen);
    for (i = 0; i < 500; i++) {
        memcpy(buf + plen + i * 4, "a : ", 4);
    }
    buf[plen + 500 * 4] = '\0';
    return buf;
}

static char *build_barracuda_hostile(void)
{
    /* a + 1900 '[' + x] 1- + 3800 '-' + " 1 x" */
    const char *tail = "x] 1-";
    const char *end = " 1 x";
    size_t n = 1 + 1900 + strlen(tail) + 3800 + strlen(end);
    char *buf = malloc(n + 1);
    size_t off = 0;

    if (!buf) {
        return NULL;
    }
    buf[off++] = 'a';
    memset(buf + off, '[', 1900);
    off += 1900;
    memcpy(buf + off, tail, strlen(tail));
    off += strlen(tail);
    memset(buf + off, '-', 3800);
    off += 3800;
    memcpy(buf + off, end, strlen(end));
    off += strlen(end);
    buf[off] = '\0';
    return buf;
}

/* What follows the prematch of Sysmon-EventID#1 in a process-create event. */
#define SYSMON_HEAD \
    ": Microsoft-Windows-Sysmon: SYSTEM: NT AUTHORITY: WIN01: Process Create:" \
    "  UtcTime: 12/20/2014 2:29 PM  ProcessGuid: {87DB-5495}  ProcessId: 3048" \
    "  Image: C:\\Windows\\system32\\svchost.exe  CommandLine: "
#define SYSMON_TAIL \
    "  User: WIN01\\Administrator  LogonGuid: {84B8-5494}  LogonId: 0x233CB" \
    "  TerminalSessionId: 1  IntegrityLevel: High  HashType: SHA1  Hash: 9FEF" \
    "  ParentProcessGuid: {84B9-5494}  ParentProcessId: 848" \
    "  ParentImage: C:\\Windows\\Explorer.EXE  ParentCommandLine: explorer"

static char *build_sysmon_blanks(void)
{
    const char *head = " Image: a  CommandLine: b";
    const char *user = "User: x";
    size_t hlen = strlen(head);
    size_t ulen = strlen(user);
    char *buf = malloc(hlen + 1700 + ulen + 3300 + 2);
    size_t off = 0;

    if (!buf) {
        return NULL;
    }
    memcpy(buf, head, hlen);
    off += hlen;
    memset(buf + off, ' ', 1700);
    off += 1700;
    memcpy(buf + off, user, ulen);
    off += ulen;
    memset(buf + off, ' ', 3300);
    off += 3300;
    buf[off++] = '.';
    buf[off] = '\0';
    return buf;
}

static char *build_sysmon_repeat(const char *unit, size_t count, size_t blanks)
{
    const char *head = " Image: a  CommandLine: b  ";
    size_t hlen = strlen(head);
    size_t ulen = strlen(unit);
    char *buf = malloc(hlen + count * ulen + blanks + 1);
    size_t i;

    if (!buf) {
        return NULL;
    }
    memcpy(buf, head, hlen);
    for (i = 0; i < count; i++) {
        memcpy(buf + hlen + i * ulen, unit, ulen);
    }
    memset(buf + hlen + count * ulen, ' ', blanks);
    buf[hlen + count * ulen + blanks] = '\0';
    return buf;
}

static char *build_repeated_char(const char *prefix, char ch, size_t count,
                                 const char *suffix)
{
    size_t plen = strlen(prefix);
    size_t slen = strlen(suffix);
    char *buf = malloc(plen + count + slen + 1);

    if (!buf) {
        return NULL;
    }
    memcpy(buf, prefix, plen);
    memset(buf + plen, ch, count);
    memcpy(buf + plen + count, suffix, slen);
    buf[plen + count + slen] = '\0';
    return buf;
}

static char *build_snort2_hostile(void)
{
    /* 270 x "1:1:1] " + "a " + 3800 x '1' + " 1 ->:2" */
    const char *unit = "1:1:1] ";
    const char *mid = "a ";
    const char *tail = " 1 ->:2";
    size_t ulen = strlen(unit);
    size_t mlen = strlen(mid);
    size_t tlen = strlen(tail);
    char *buf = malloc(270 * ulen + mlen + 3800 + tlen + 1);
    size_t off = 0;
    size_t i;

    if (!buf) {
        return NULL;
    }
    for (i = 0; i < 270; i++) {
        memcpy(buf + off, unit, ulen);
        off += ulen;
    }
    memcpy(buf + off, mid, mlen);
    off += mlen;
    memset(buf + off, '1', 3800);
    off += 3800;
    memcpy(buf + off, tail, tlen);
    off += tlen;
    buf[off] = '\0';
    return buf;
}

int main(int argc, char **argv)
{
    int failed = 0;
    char *xml;
    char *msauth_xml = NULL;
    char *win_pat;
    char *bar_pat;
    char *bar_pre;
    char *sys_pat;
    char *gs_pre;
    char *snort_pat;
    char *ssh_osx_pat;
    char *vsftpd_pat;
    char *win_hostile;
    char *bar_hostile;
    char *sys_blanks;
    char *sys_labels;
    char *sys_users;
    char *gs_hostile;
    char *snort_hostile;
    char *ssh_osx_hostile;
    char *vsftpd_hostile;
    char found[PATH_MAX];
    char msauth_path[PATH_MAX];
    const char *path;
    const char *slash;

    (void)argc;
    printf("=== ANT-2026-7ME0G28I / ANT-2026-5LU1ZUY1: decoder ReDoS ===\n");

    path = find_decoder_xml(argv[0], found, sizeof(found));
    if (!path) {
        printf("FAIL: cannot find etc/decoder.xml "
               "(tried cwd/argv parents; file lives at repo etc/decoder.xml)\n");
        return 1;
    }
    xml = read_file(path, NULL);
    if (!xml) {
        printf("FAIL: cannot read %s\n", path);
        return 1;
    }
    printf("using %s\n", path);

    win_pat = extract_concat_tag(xml, "<decoder name=\"windows1\">",
                                 "<pcre2", "</pcre2>");
    bar_pat = extract_concat_tag(xml, "<decoder name=\"barracuda-svf1\">",
                                 "<pcre2", "</pcre2>");
    bar_pre = extract_concat_tag(xml, "<decoder name=\"barracuda-svf1\">",
                                 "<prematch_pcre2", "</prematch_pcre2>");
    sys_pat = extract_concat_tag(xml, "<decoder name=\"Sysmon-EventID#1\">",
                                 "<pcre2", "</pcre2>");
    gs_pre = extract_concat_tag(xml, "<decoder name=\"grandstream-ata\">",
                                "<prematch_pcre2", "</prematch_pcre2>");
    snort_pat = extract_concat_tag(xml, "<decoder name=\"snort2\">",
                                   "<pcre2", "</pcre2>");
    ssh_osx_pat = extract_concat_tag(xml, "<decoder name=\"ssh-osx-refuse\">",
                                     "<pcre2", "</pcre2>");
    vsftpd_pat = extract_concat_tag(xml, "<decoder name=\"vsftpd_connect\">",
                                    "<pcre2", "</pcre2>");
    if (!win_pat || !bar_pat || !bar_pre || !sys_pat || !gs_pre ||
        !snort_pat || !ssh_osx_pat || !vsftpd_pat) {
        printf("FAIL: could not extract decoder patterns\n");
        free(win_pat);
        free(bar_pat);
        free(bar_pre);
        free(sys_pat);
        free(gs_pre);
        free(snort_pat);
        free(ssh_osx_pat);
        free(vsftpd_pat);
        free(xml);
        return 1;
    }

    /* Fixed patterns: lazy log prefix + [^:]+ for source/user/domain; no
     * "(\\S+)\\]" on barracuda. Reject the old greedy ".+: " header form. */
    if (strstr(win_pat, ".+: (") != NULL || strstr(win_pat, "(.+):") != NULL) {
        printf("FAIL: windows1 pattern still uses greedy .+: fields: %s\n",
               win_pat);
        failed = 1;
    } else if (strstr(win_pat, "[^:]+") == NULL) {
        printf("FAIL: windows1 pattern missing [^:]+: %s\n", win_pat);
        failed = 1;
    } else if (strstr(win_pat, "(?:.+?):") == NULL && strstr(win_pat, "^[^:]+:") == NULL) {
        printf("FAIL: windows1 log prefix must be non-capturing or [^:]+: %s\n",
               win_pat);
        failed = 1;
    } else {
        printf("ok: windows1 pattern bounds header fields\n");
    }
    if (strstr(bar_pat, "(\\S+)\\]") != NULL || strstr(bar_pre, "\\[\\S+\\]") != NULL) {
        printf("FAIL: barracuda-svf1 still uses \\S+ inside brackets "
               "(pcre2='%s' prematch='%s')\n", bar_pat, bar_pre);
        failed = 1;
    } else if (strstr(bar_pat, "[^\\s\\[\\]]+") == NULL) {
        printf("FAIL: barracuda-svf1 missing bracket-safe class: %s\n", bar_pat);
        failed = 1;
    } else {
        printf("ok: barracuda-svf1 pattern tightens bracket/id classes\n");
    }

    /* Check msauth_rules.xml sibling rules 18250/18251/18253/18254 no longer
     * contain the quadratic ".+[ ]*-" overlap (ANT-2026-5LU1ZUY1). */
    slash = strrchr(path, '/');
    if (slash) {
        snprintf(msauth_path, sizeof(msauth_path), "%.*s/rules/msauth_rules.xml",
                 (int)(slash - path), path);
        msauth_xml = read_file(msauth_path, NULL);
    }
    if (!msauth_xml) {
        printf("FAIL: cannot read %s\n", msauth_path);
        failed = 1;
    } else if (strstr(msauth_xml, "21.+[ ]*-") != NULL) {
        printf("FAIL: msauth_rules.xml still contains quadratic '21.+[ ]*-'\n");
        failed = 1;
    } else {
        printf("ok: msauth_rules.xml removes quadratic '21.+[ ]*-' overlap\n");
    }
    free(msauth_xml);

    win_hostile = build_windows_hostile();
    bar_hostile = build_barracuda_hostile();
    sys_blanks = build_sysmon_blanks();
    sys_labels = build_sysmon_repeat(
        "User: c  LogonGuid: d  LogonId: e  TerminalSessionId: f  "
        "IntegrityLevel: g  HashType: h  Hash: i  ParentProcessGuid: j  "
        "ParentProcessID: k  ParentImage: l  ", 30, 1000);
    sys_users = build_sysmon_repeat("x User: ", 700, 0);
    gs_hostile = build_repeated_char("HT502: [00:0B:82:14:5B:94]", '-', 5600, "");
    snort_hostile = build_snort2_hostile();
    ssh_osx_hostile = build_repeated_char("from a (", 'a', 5600, ") x");
    vsftpd_hostile = build_repeated_char("CONNECT: Client \"", 'a', 5600, "\" x");
    if (!win_hostile || !bar_hostile || !sys_blanks || !sys_labels ||
        !sys_users || !gs_hostile || !snort_hostile || !ssh_osx_hostile ||
        !vsftpd_hostile) {
        printf("FAIL: OOM building subjects\n");
        failed = 1;
        goto cleanup;
    }

    failed |= run_match("windows1 benign header", win_pat,
                        "Application: INFORMATION(1): MyApp: bob: CORP: WIN01: hello",
                        1, 1, "INFORMATION");
    failed |= run_match("windows1 colon in log name", win_pat,
                        "c:\\program files\\7-zip\\7z.dll: INFORMATION(1): MyApp: "
                        "bob: CORP: WIN01: hello",
                        1, 1, "INFORMATION");
    failed |= run_match("windows1 hostile ': ' message", win_pat, win_hostile,
                        1, 1, "INFORMATION");
    failed |= run_match(
        "barracuda-svf1 benign", bar_pat,
        "host[192.0.2.25] 1184286052-1b2c3d-4e5f 1184286052 1184286054 RECV ",
        1, 1, "192.0.2.25");
    /* Second alternative: group 1 is unset; OSSEC skips empty groups for order. */
    failed |= run_match(
        "barracuda-svf1 bare-IP SEND", bar_pat,
        "127.0.0.1 1406248798-06f4a35b4de6bd0001-3QeedR 0 0 SEND ",
        1, 1, NULL);
    failed |= run_match(
        "barracuda-svf1 prematch benign", bar_pre,
        "host[192.0.2.25] 1184286052-1b2c3d-4e5f 1184286052 1184286054 RECV ",
        1, 1, NULL);
    /* Hostile line must not burn the match budget (no match is fine). */
    failed |= run_match("barracuda-svf1 hostile brackets/dashes", bar_pat,
                        bar_hostile, 0, 1, NULL);
    failed |= run_match("barracuda-svf1 prematch hostile", bar_pre,
                        bar_hostile, 1, 1, NULL);

    /* Sysmon-EventID#1 (ANT-2026-5LU1ZUY1) */
    failed |= run_match("Sysmon-EventID#1 benign", sys_pat,
                        SYSMON_HEAD "notepad.exe C:\\ossec.log" SYSMON_TAIL,
                        1, 1, "C:\\Windows\\system32\\svchost.exe");
    failed |= run_match("Sysmon-EventID#1 empty command line", sys_pat,
                        SYSMON_HEAD SYSMON_TAIL,
                        1, 1, "C:\\Windows\\system32\\svchost.exe");
    failed |= run_match("Sysmon-EventID#1 labels in command line", sys_pat,
                        SYSMON_HEAD "a.exe  User: x  LogonGuid: y z  "
                        "IntegrityLevel: Low  HashType: MD5" SYSMON_TAIL,
                        1, 1, "C:\\Windows\\system32\\svchost.exe");
    failed |= run_match("Sysmon-EventID#1 hostile blanks", sys_pat,
                        sys_blanks, 0, 1, NULL);
    failed |= run_match("Sysmon-EventID#1 hostile repeated labels", sys_pat,
                        sys_labels, 0, 1, NULL);
    failed |= run_match("Sysmon-EventID#1 hostile repeated User", sys_pat,
                        sys_users, 0, 1, NULL);

    /* grandstream-ata, snort2, ssh-osx-refuse, vsftpd_connect (ANT-2026-5LU1ZUY1) */
    failed |= run_match("grandstream-ata benign", gs_pre,
                        "HT502: [00:0B:82:14:5B:94] Transport error (-1) for transaction 2677",
                        1, 1, NULL);
    failed |= run_match("grandstream-ata hostile punctuation", gs_pre,
                        gs_hostile, 0, 1, NULL);
    failed |= run_match("snort2 benign ICMP (no port)", snort_pat,
                        "1:469:3] ICMP PING {ICMP} 10.4.12.26 -> 10.4.10.231",
                        1, 1, "1:469:3");
    failed |= run_match("snort2 hostile digits", snort_pat,
                        snort_hostile, 0, 1, NULL);
    failed |= run_match("ssh-osx-refuse benign", ssh_osx_pat,
                        "from 103.79.143.159 (103.79.143.159)",
                        1, 1, NULL);
    failed |= run_match("ssh-osx-refuse hostile run", ssh_osx_pat,
                        ssh_osx_hostile, 0, 1, NULL);
    failed |= run_match("vsftpd_connect benign", vsftpd_pat,
                        "CONNECT: Client \"192.0.2.1\"",
                        1, 1, "CONNECT");
    failed |= run_match("vsftpd_connect hostile run", vsftpd_pat,
                        vsftpd_hostile, 0, 1, NULL);

cleanup:
    free(win_pat);
    free(bar_pat);
    free(bar_pre);
    free(sys_pat);
    free(gs_pre);
    free(snort_pat);
    free(ssh_osx_pat);
    free(vsftpd_pat);
    free(win_hostile);
    free(bar_hostile);
    free(sys_blanks);
    free(sys_labels);
    free(sys_users);
    free(gs_hostile);
    free(snort_hostile);
    free(ssh_osx_hostile);
    free(vsftpd_hostile);
    free(xml);

    if (failed) {
        printf("FAIL: ANT-2026-7ME0G28I / ANT-2026-5LU1ZUY1 regression\n");
        return 1;
    }
    printf("PASS: ANT-2026-7ME0G28I / ANT-2026-5LU1ZUY1 regression\n");
    return 0;
}
