/* Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "shared.h"
#include "rules.h"
#include "alerts.h"
#include "config.h"
#include "active-response.h"
#include "os_net/os_net.h"
#include "os_regex/os_regex.h"
#include "os_execd/execd.h"
#include "eventinfo.h"


const char *OS_ARUsername(const Eventinfo *lf)
{
    if (!lf) {
        return NULL;
    }

    return ar_pick_username(lf->dstuser, lf->srcuser);
}

void OS_Exec(int execq, int arq, const Eventinfo *lf, const active_response *ar)
{
    char exec_msg[OS_SIZE_1024 + 1];
    char ip_buf[128];
    const char *ip;
    const char *user;
    char *filename = NULL;
    long alert_id;
    int result;

    ip = user = "-";
    alert_id = lf->alert_id ? lf->alert_id : __crt_ftell;

    /* Clean the IP */
    if (lf->srcip && (ar->ar_cmd->expect & SRCIP)) {
        ip = ar_clean_srcip(lf->srcip, ip_buf, sizeof(ip_buf));
        /* A link-local address is meaningful only on its own link: do not
         * strip %zone for responses targeting other hosts (all, server,
         * defined-agent), so ar_safe_argument() refuses them (ANT-2026-N1BSOUYK). */
        if (ip == ip_buf &&
                (ar->location & (AS_ONLY | ALL_AGENTS | SPECIFIC_AGENT))) {
            ip = lf->srcip;
        }

        /* Shell metacharacters in srcip must not reach an active-response
         * script. IPv6 colons are allowed; escaping them would change the
         * address the firewall command receives.
         */
        if (!ar_safe_argument(ip)) {
            merror("%s: Active response '%s' not executed: srcip is not a safe address or name.",
                   ARGV0, ar->name);
            return;
        }

        /* The allow list below can only look up a literal address, and
         * treats anything else as not listed. Text that is neither an
         * address nor a host name ("192.168.", "192.168.2.012") may still
         * mean a whole network to the tool behind a script: refuse it.
         */
        if (OS_IsValidIP(ip, NULL) != 1 && !ar_safe_hostname(ip)) {
            merror("%s: Active response '%s' not executed: srcip is not an address or a host name.",
                   ARGV0, ar->name);
            return;
        }

        /* Check if IP is to be ignored */
        if (Config.allow_list) {
            if (OS_IPFoundList(ip, Config.allow_list)) {
                return;
            }
        }

        /* Check if it is a hostname */
        if (Config.hostname_allow_list) {
            size_t srcip_size;
            char **wl;

            srcip_size = strlen(ip);

            wl = Config.hostname_allow_list;
            while (*wl) {
                if (strncmp(*wl, ip, srcip_size) == 0) {
                    return;
                }
                wl++;
            }
        }
    }

    /* Get username (dstuser preferred, srcuser fallback) */
    if (ar->ar_cmd->expect & USERNAME) {
        const char *uname = OS_ARUsername(lf);
        if (uname) {
            /* A bad or over-long account name must not cancel a response that
             * also blocks the source address. "-" is the existing placeholder
             * and the account scripts reject it (ANT-2026-196RVVV9).
             */
            if (ar_safe_argument(uname) &&
                    strchr(uname, ':') == NULL &&
                    strlen(uname) <= 256) {
                user = uname;
            } else {
                merror("%s: Active response '%s': unsafe user name replaced with '-'.",
                       ARGV0, ar->name);
            }
        }
    }

    /* Get filename */
    if (lf->filename && (ar->ar_cmd->expect & FILENAME)) {
        size_t loc_len = strlen(lf->location);

        /* execd does not split the request at a space that has a backslash
         * before it. The location is not escaped, so one that ends in a
         * backslash would join with the file name.
         */
        if (loc_len && lf->location[loc_len - 1] == '\\') {
            merror("%s: Active response request for '%s' has an invalid "
                   "location. Ignoring it.", ARGV0, ar->name);
            return;
        }

        /* Escape first so a control character becomes "\_" (distinct from a
         * literal '_' in argv), then replace raw controls in place so
         * downstream unpatched agents also never split on "\<tab>\ ".
         */
        filename = os_shell_escape(lf->filename);
        replace_control_characters(filename, '_');
    }

    /* Active Response on the server
     * The response must be here if the ar->location is set to AS
     * or the ar->location is set to local (REMOTE_AGENT) and the
     * event location is from here.
     */
    if ((ar->location & AS_ONLY) ||
            ((ar->location & REMOTE_AGENT) && (lf->location[0] != '(')) ) {
        if (!(Config.ar & LOCAL_AR)) {
            goto cleanup;
        }

        result = snprintf(exec_msg, OS_SIZE_1024,
                          "%s %s %s %ld.%ld %d %s %s",
                          ar->name,
                          user,
                          ip,
                          (long int)lf->time,
                          alert_id,
                          lf->generated_rule->sigid,
                          lf->location,
                          filename ? filename : "-");

        /* Prefer a complete name/user/IP over a clipped request. If only the
         * trailing location/filename overflow, retry with placeholders so
         * IP-based responses still run; if the prefix itself cannot fit
         * (e.g. a ~1 KB user name), drop the request.
         */
        if (result < 0 || result >= OS_SIZE_1024) {
            result = snprintf(exec_msg, OS_SIZE_1024,
                              "%s %s %s %ld.%ld %d %s %s",
                              ar->name,
                              user,
                              ip,
                              (long int)lf->time,
                              alert_id,
                              lf->generated_rule->sigid,
                              "-",
                              "-");
            if (result < 0 || result >= OS_SIZE_1024) {
                merror("%s: Active response '%s' request too long. Ignoring it.",
                       ARGV0, ar->name);
                goto cleanup;
            }
            merror("%s: Active response '%s' location/filename truncated.",
                   ARGV0, ar->name);
        }

        if (execq < 1) {
            merror("%s: Error communicating with execd (q < 1).", ARGV0);
        }

        if (OS_SendUnix(execq, exec_msg, 0) < 0) {
            merror("%s: Error communicating with execd.", ARGV0);
        }
    }

    /* Active Response to the forwarder */
    else if ((Config.ar & REMOTE_AR)) {
        int rc;
        char *ar_hdr = NULL;

        /* remoted reads routing flags immediately after the source field.
         * Truncate agent locations at "->" so log-/agent-controlled text
         * cannot inject flags or a command (ANT-2026-PMMTS4QR). */
        if (OS_AR_FormatRemoteHdr(lf->location,
                                  (ar->location & ALL_AGENTS) ? ALL_AGENTS_C : NONE_C,
                                  (ar->location & REMOTE_AGENT) ? REMOTE_AGENT_C : NONE_C,
                                  (ar->location & SPECIFIC_AGENT) ? SPECIFIC_AGENT_C : NONE_C,
                                  &ar_hdr) != 0) {
            merror("%s: Invalid agent location '%s'. Ignoring active "
                   "response.", ARGV0, lf->location);
            goto cleanup;
        }

        result = snprintf(exec_msg, OS_SIZE_1024,
                          "%s %s %s %s %s %ld.%ld %d %s %s",
                          ar_hdr,
                          ar->agent_id != NULL ? ar->agent_id : "(null)",
                          ar->name,
                          user,
                          ip,
                          (long int)lf->time,
                          alert_id,
                          lf->generated_rule->sigid,
                          lf->location,
                          filename ? filename : "-");

        if (result < 0 || result >= OS_SIZE_1024) {
            result = snprintf(exec_msg, OS_SIZE_1024,
                              "%s %s %s %s %s %ld.%ld %d %s %s",
                              ar_hdr,
                              ar->agent_id != NULL ? ar->agent_id : "(null)",
                              ar->name,
                              user,
                              ip,
                              (long int)lf->time,
                              alert_id,
                              lf->generated_rule->sigid,
                              "-",
                              "-");
            if (result < 0 || result >= OS_SIZE_1024) {
                free(ar_hdr);
                merror("%s: Active response '%s' request too long. Ignoring it.",
                       ARGV0, ar->name);
                goto cleanup;
            }
            merror("%s: Active response '%s' location/filename truncated.",
                   ARGV0, ar->name);
        }
        free(ar_hdr);

        if ((rc = OS_SendUnix(arq, exec_msg, 0)) < 0) {
            if (rc == OS_SOCKBUSY) {
                merror("%s: AR socket busy.", ARGV0);
            } else {
                merror("%s: AR socket error (shutdown?).", ARGV0);
            }
            merror("%s: Error communicating with ar queue (%d).", ARGV0, rc);
        }
    }

    cleanup:

    /* Clean up Memory */
    free(filename);

    return;
}

