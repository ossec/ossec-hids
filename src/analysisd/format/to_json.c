/* Copyright (C) 2015 Trend Micro Inc.
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.  
 */

#include "to_json.h"
#include "json_extended.h"
#include "shared.h"
#include "rules.h"
#include "cJSON.h"
#include "config.h"
#include <sys/resource.h>



/* Replace any byte not part of a well-formed UTF-8 sequence (rejecting
 * overlong encodings, UTF-16 surrogates, and > U+10FFFF) in place with '?'
 * so alerts.json / archives.json remain valid RFC 8259 UTF-8 JSON even when
 * logs contain arbitrary bytes (ANT-2026-6FDVGL5B).
 */
static void json_force_utf8(char *s)
{
    unsigned char *p;

    if (!s) {
        return;
    }

    p = (unsigned char *)s;
    while (*p != '\0') {
        unsigned char b0 = p[0];

        if (b0 < 0x80) {
            p++;
            continue;
        }
        /* 2-byte sequence: U+0080..U+07FF (C2..DF 80..BF) */
        if (b0 >= 0xC2 && b0 <= 0xDF) {
            if ((p[1] & 0xC0) == 0x80) {
                p += 2;
                continue;
            }
        }
        /* 3-byte sequence: U+0800..U+FFFF excluding surrogates U+D800..U+DFFF */
        else if (b0 >= 0xE0 && b0 <= 0xEF) {
            unsigned char b1 = p[1];
            unsigned char b2 = (b1 != '\0') ? p[2] : 0;
            int b1_ok = 0;

            if (b0 == 0xE0) {
                b1_ok = (b1 >= 0xA0 && b1 <= 0xBF);
            } else if (b0 == 0xED) {
                b1_ok = (b1 >= 0x80 && b1 <= 0x9F);
            } else {
                b1_ok = (b1 >= 0x80 && b1 <= 0xBF);
            }
            if (b1_ok && (b2 & 0xC0) == 0x80) {
                p += 3;
                continue;
            }
        }
        /* 4-byte sequence: U+10000..U+10FFFF */
        else if (b0 >= 0xF0 && b0 <= 0xF4) {
            unsigned char b1 = p[1];
            unsigned char b2 = (b1 != '\0') ? p[2] : 0;
            unsigned char b3 = (b2 != '\0') ? p[3] : 0;
            int b1_ok = 0;

            if (b0 == 0xF0) {
                b1_ok = (b1 >= 0x90 && b1 <= 0xBF);
            } else if (b0 == 0xF4) {
                b1_ok = (b1 >= 0x80 && b1 <= 0x8F);
            } else {
                b1_ok = (b1 >= 0x80 && b1 <= 0xBF);
            }
            if (b1_ok && (b2 & 0xC0) == 0x80 && (b3 & 0xC0) == 0x80) {
                p += 4;
                continue;
            }
        }

        *p = '?';
        p++;
    }
}

/* Convert Eventinfo to json */
char *Eventinfo_to_jsonstr(const Eventinfo *lf)
{
    cJSON *root;
    cJSON *rule;
    cJSON *file_diff;
    char *out;
    int i;

    extern long int __crt_ftell;

    root = cJSON_CreateObject();
    
    cJSON_AddItemToObject(root, "rule", rule = cJSON_CreateObject());

    if ( lf->time ) {

        char alert_id[23];
        double timestamp_ms;
        long id_part = lf->alert_id ? lf->alert_id : __crt_ftell;
        timestamp_ms = ((double)lf->time)*1000;
        alert_id[22] = '\0';
        if((snprintf(alert_id, 22, "%ld.%ld", (long int)lf->time, id_part)) < 0) {
            merror("snprintf failed");
        }

        cJSON_AddStringToObject(root, "id", alert_id);
        cJSON_AddNumberToObject(root, "TimeStamp", timestamp_ms);
    }


    if(lf->generated_rule){
        if(lf->generated_rule->level) {
            cJSON_AddNumberToObject(rule, "level", lf->generated_rule->level);
        }
        {
            const char *rule_comment = EventRuleComment(lf);

            if (rule_comment) {
                cJSON_AddStringToObject(rule, "comment", rule_comment);
            }
        }
        if(lf->generated_rule->sigid) {
            cJSON_AddNumberToObject(rule, "sidid", lf->generated_rule->sigid);
        }
        if(lf->generated_rule->cve) {
            cJSON_AddStringToObject(rule, "cve", lf->generated_rule->cve);
        }
        if(lf->generated_rule->info) {
            cJSON_AddStringToObject(rule, "info", lf->generated_rule->info);
        }
        if(lf->generated_rule->frequency){
            cJSON_AddNumberToObject(rule, "frequency", lf->generated_rule->frequency);
        }
        if(lf->generated_rule->firedtimes){
            cJSON_AddNumberToObject(rule, "firedtimes", lf->generated_rule->firedtimes);
        }
    }

    if( lf->decoder_info->name ) {
        cJSON_AddStringToObject(root, "decoder", lf->decoder_info->name);
    }
    if( lf->decoder_info->parent ) {
        cJSON_AddStringToObject(root, "decoder_parent", lf->decoder_info->parent);
    }

    if (lf->action) {
        cJSON_AddStringToObject(root, "action", lf->action);
    }
    if (lf->protocol) {
        cJSON_AddStringToObject(root, "protocol", lf->protocol);
    }
    if (lf->srcip) {
        cJSON_AddStringToObject(root, "srcip", lf->srcip);
    }

#ifdef LIBGEOIP_ENABLED
    if (Config.geoip_jsonout) {
        if (lf->srcgeoip) {
            cJSON_AddStringToObject(root, "srcgeoip", lf->srcgeoip);
        }
        if (lf->src_country) {
            cJSON_AddStringToObject(root, "src_country", lf->src_country);
        }
        if (lf->src_region) {
            cJSON_AddStringToObject(root, "src_region", lf->src_region);
        }
        if (lf->src_city) {
            cJSON_AddStringToObject(root, "src_city", lf->src_city);
        }
        if (lf->srcasn) {
            cJSON_AddStringToObject(root, "srcasn", lf->srcasn);
        }
        if (lf->srcas_org) {
            cJSON_AddStringToObject(root, "srcas_org", lf->srcas_org);
        }
    }
#endif

    if (lf->srcport) {
        cJSON_AddStringToObject(root, "srcport", lf->srcport);
    }
    if (lf->srcuser) {
        cJSON_AddStringToObject(root, "srcuser", lf->srcuser);
    }
    if (lf->dstip) {
        cJSON_AddStringToObject(root, "dstip", lf->dstip);
    }
#ifdef LIBGEOIP_ENABLED
    if (Config.geoip_jsonout) {
        if (lf->dstgeoip) {
            cJSON_AddStringToObject(root, "dstgeoip", lf->dstgeoip);
        }
        if (lf->dst_country) {
            cJSON_AddStringToObject(root, "dst_country", lf->dst_country);
        }
        if (lf->dst_region) {
            cJSON_AddStringToObject(root, "dst_region", lf->dst_region);
        }
        if (lf->dst_city) {
            cJSON_AddStringToObject(root, "dst_city", lf->dst_city);
        }
        if (lf->dstasn) {
            cJSON_AddStringToObject(root, "dstasn", lf->dstasn);
        }
        if (lf->dstas_org) {
            cJSON_AddStringToObject(root, "dstas_org", lf->dstas_org);
        }
    }
#endif

    if (lf->dstport) {
        cJSON_AddStringToObject(root, "dstport", lf->dstport);
    }
    if (lf->dstuser) {
        cJSON_AddStringToObject(root, "dstuser", lf->dstuser);
    }
    if (lf->location) {
        cJSON_AddStringToObject(root, "location", lf->location);
    }
    if (lf->full_log) {
        cJSON_AddStringToObject(root, "full_log", lf->full_log);
    }
    {
        /* Event-owned snapshot only: rule->last_events is shared with the
         * matching threads and only valid under rule->mutex. */
        char **lasts = lf->alert_last_events;

        if (lasts && lasts[1] && lasts[1][0]) {
            cJSON_AddStringToObject(root, "previous_output", lasts[1]);
        }
    }

    if (lf->filename) {
        file_diff = cJSON_CreateObject();
        cJSON_AddItemToObject(root, "SyscheckFile", file_diff);

        cJSON_AddStringToObject(file_diff, "path", lf->filename);

        if (lf->md5_before && lf->md5_after && strcmp(lf->md5_before, lf->md5_after) != 0  ) {
            cJSON_AddStringToObject(file_diff, "md5_before", lf->md5_before);
            cJSON_AddStringToObject(file_diff, "md5_after", lf->md5_after);
        } else if (!lf->md5_before && lf->md5_after) {
            cJSON_AddStringToObject(file_diff, "md5_after", lf->md5_after);
        }
        if(lf->sha1_before && lf->sha1_after && strcmp(lf->sha1_before, lf->sha1_after) != 0) {
            cJSON_AddStringToObject(file_diff, "sha1_before", lf->sha1_before);
            cJSON_AddStringToObject(file_diff, "sha1_after", lf->sha1_after);
        } else if (!lf->sha1_before && lf->sha1_after) {
            cJSON_AddStringToObject(file_diff, "sha1_after", lf->sha1_after);
        }
        if(lf->sha256_before && lf->sha256_after && strcmp(lf->sha256_before, lf->sha256_after) != 0) {
            cJSON_AddStringToObject(file_diff, "sha256_before", lf->sha256_before);
            cJSON_AddStringToObject(file_diff, "sha256_after", lf->sha256_after);
        } else if (!lf->sha256_before && lf->sha256_after) {
            cJSON_AddStringToObject(file_diff, "sha256_after", lf->sha256_after);
        }
        if (lf->size_before && lf->size_after && strcmp(lf->size_before, lf->size_after) != 0) {
            cJSON_AddStringToObject(file_diff, "size_before", lf->size_before);
            cJSON_AddStringToObject(file_diff, "size_after", lf->size_after);
        } else if (!lf->size_before && lf->size_after) {
            cJSON_AddStringToObject(file_diff, "size_after", lf->size_after);
        }
        if(lf->owner_before && lf->owner_after && strcmp(lf->owner_before, lf->owner_after) != 0) {
            cJSON_AddStringToObject(file_diff, "owner_before", lf->owner_before);
            cJSON_AddStringToObject(file_diff, "owner_after", lf->owner_after);
        } else if (!lf->owner_before && lf->owner_after) {
            cJSON_AddStringToObject(file_diff, "owner_after", lf->owner_after);
        }
        if(lf->gowner_before && lf->gowner_after && strcmp(lf->gowner_before, lf->gowner_after) != 0) {
            cJSON_AddStringToObject(file_diff, "gowner_before", lf->gowner_before);
            cJSON_AddStringToObject(file_diff, "gowner_after", lf->gowner_after);
        } else if (!lf->gowner_before && lf->gowner_after) {
            cJSON_AddStringToObject(file_diff, "gowner_after", lf->gowner_after);
        }
        if (lf->uname_before && lf->uname_after && strcmp(lf->uname_before, lf->uname_after) != 0) {
            cJSON_AddStringToObject(file_diff, "uname_before", lf->uname_before);
            cJSON_AddStringToObject(file_diff, "uname_after", lf->uname_after);
        } else if (!lf->uname_before && lf->uname_after) {
            cJSON_AddStringToObject(file_diff, "uname_after", lf->uname_after);
        }
        if (lf->gname_before && lf->gname_after && strcmp(lf->gname_before, lf->gname_after) != 0) {
            cJSON_AddStringToObject(file_diff, "gname_before", lf->gname_before);
            cJSON_AddStringToObject(file_diff, "gname_after", lf->gname_after);
        } else if (!lf->gname_before && lf->gname_after) {
            cJSON_AddStringToObject(file_diff, "gname_after", lf->gname_after);
        }
        if(lf->perm_before && lf->perm_after && (lf->perm_before != lf->perm_after)) {
            cJSON_AddNumberToObject(file_diff, "perm_before", lf->perm_before);
            cJSON_AddNumberToObject(file_diff, "perm_after", lf->perm_after);
        } else if (!lf->perm_before && lf->perm_after) {
            cJSON_AddNumberToObject(file_diff, "perm_after", lf->perm_after);
        }
        if (lf->mtime_before && lf->mtime_after && strcmp(lf->mtime_before, lf->mtime_after) != 0) {
            cJSON_AddStringToObject(file_diff, "mtime_before", lf->mtime_before);
            cJSON_AddStringToObject(file_diff, "mtime_after", lf->mtime_after);
        } else if (!lf->mtime_before && lf->mtime_after) {
            cJSON_AddStringToObject(file_diff, "mtime_after", lf->mtime_after);
        }
        if (lf->inode_before && lf->inode_after && strcmp(lf->inode_before, lf->inode_after) != 0) {
            cJSON_AddStringToObject(file_diff, "inode_before", lf->inode_before);
            cJSON_AddStringToObject(file_diff, "inode_after", lf->inode_after);
        } else if (!lf->inode_before && lf->inode_after) {
            cJSON_AddStringToObject(file_diff, "inode_after", lf->inode_after);
        }
        if (lf->changed_content && lf->changed_content[0] != '\0') {
            cJSON_AddStringToObject(file_diff, "diff", lf->changed_content);
        }
    }
    if ( lf->hostname ) {
        cJSON_AddStringToObject(root, "hostname", lf->hostname);
    }
    if ( lf->program_name ) {
        cJSON_AddStringToObject(root, "program_name", lf->program_name);
    }
    if ( lf->status ) {
        cJSON_AddStringToObject(root, "status", lf->status);
    }
    if(lf->command)
        cJSON_AddStringToObject(root, "command", lf->command);
 
    if ( lf->url ) {
        cJSON_AddStringToObject(root, "url", lf->url);
    }
    if ( lf->data ) {
        cJSON_AddStringToObject(root, "data", lf->data);
    }
    if ( lf->systemname ) {
        cJSON_AddStringToObject(root, "systemname", lf->systemname);
    }

    // DecoderInfo
    if(lf->decoder_info){
        cJSON *decoder;
        // Dynamic fields
        if (lf->decoder_info->fields) {
            for (i = 0; i < Config.decoder_order_size; i++) {
                if (lf->decoder_info->fields[i] && lf->fields[i]) {
                    cJSON_AddStringToObject(root, lf->decoder_info->fields[i], lf->fields[i]);
                }
            }
        }

        cJSON_AddItemToObject(root, "decoder_desc", decoder = cJSON_CreateObject());

        if (lf->decoder_info->fts)
            cJSON_AddNumberToObject(decoder, "fts", lf->decoder_info->fts);
        if (lf->decoder_info->accumulate)
            cJSON_AddNumberToObject(decoder, "accumulate", lf->decoder_info->accumulate);

        if (lf->decoder_info->parent)
            cJSON_AddStringToObject(decoder, "parent", lf->decoder_info->parent);
        if (lf->decoder_info->name)
            cJSON_AddStringToObject(decoder, "name", lf->decoder_info->name);
        if (lf->decoder_info->ftscomment)
            cJSON_AddStringToObject(decoder, "ftscomment", lf->decoder_info->ftscomment);

    }


    W_ParseJSON(root, lf);

    out = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    json_force_utf8(out);
    return out;
}

/* Convert Archiveinfo to json */
char *Archiveinfo_to_jsonstr(const Eventinfo *lf)
{
    cJSON *root;
    char *out;
    int i;

    root = cJSON_CreateObject();

    if(lf->program_name)
	   cJSON_AddStringToObject(root, "program_name", lf->program_name);

    if(lf->log)
       cJSON_AddStringToObject(root, "log", lf->log);

   if(lf->srcip)
       cJSON_AddStringToObject(root, "srcip", lf->srcip); 

   if(lf->dstip)
       cJSON_AddStringToObject(root, "dstip", lf->dstip); 

   if(lf->srcport)
       cJSON_AddStringToObject(root, "srcport", lf->srcport); 

   if(lf->dstport)
       cJSON_AddStringToObject(root, "dstport", lf->dstport); 

   if(lf->protocol)
       cJSON_AddStringToObject(root, "protocol", lf->protocol);

   if(lf->action)
       cJSON_AddStringToObject(root, "action", lf->action);

   if(lf->srcuser)
       cJSON_AddStringToObject(root, "srcuser", lf->srcuser);

   if(lf->dstuser)
       cJSON_AddStringToObject(root, "dstuser", lf->dstuser);

   if(lf->id)
       cJSON_AddStringToObject(root, "id", lf->id);

   if(lf->status)
       cJSON_AddStringToObject(root, "status", lf->status);

   if(lf->command)
       cJSON_AddStringToObject(root, "command", lf->command);

   if(lf->url)
       cJSON_AddStringToObject(root, "url", lf->url);

   if(lf->data)
       cJSON_AddStringToObject(root, "data", lf->data);

   if(lf->systemname)
       cJSON_AddStringToObject(root, "systemname", lf->systemname);

  
   if (lf->filename) {
       cJSON_AddStringToObject(root, "filename", lf->filename);

       if (lf->md5_before && lf->md5_after && (strcmp(lf->md5_before, lf->md5_after) != 0)) {
           cJSON_AddStringToObject(root, "md5_before", lf->md5_before);
           cJSON_AddStringToObject(root, "md5_after", lf->md5_after);
       }
       if (lf->sha1_before && lf->sha1_after && (strcmp(lf->sha1_before, lf->sha1_after) != 0)) {
           cJSON_AddStringToObject(root, "sha1_before", lf->sha1_before);
           cJSON_AddStringToObject(root, "sha1_after", lf->sha1_after);
       }
        if (lf->sha256_before && lf->sha256_after && (strcmp(lf->sha256_before, lf->sha256_after) != 0)) {
            cJSON_AddStringToObject(root, "sha256_before", lf->sha256_before);
            cJSON_AddStringToObject(root, "sha256_after", lf->sha256_after);
        }
       if (lf->size_before && lf->size_after && (strcmp(lf->size_before, lf->size_after) != 0)) {
           cJSON_AddStringToObject(root, "size_before", lf->size_before);
           cJSON_AddStringToObject(root, "size_after", lf->size_after);
       } else if (!lf->size_before && lf->size_after) {
           cJSON_AddStringToObject(root, "size_after", lf->size_after);
       }
       if (lf->owner_before && lf->owner_after && (strcmp(lf->owner_before, lf->owner_after) != 0)) {
           cJSON_AddStringToObject(root, "owner_before", lf->owner_before);
           cJSON_AddStringToObject(root, "owner_after", lf->owner_after);
       } else if (!lf->owner_before && lf->owner_after) {
           cJSON_AddStringToObject(root, "owner_after", lf->owner_after);
       }
       if (lf->gowner_before && lf->gowner_after && (strcmp(lf->gowner_before, lf->gowner_after) != 0)) {
           cJSON_AddStringToObject(root, "gowner_before", lf->gowner_before);
           cJSON_AddStringToObject(root, "gowner_after", lf->gowner_after);
       } else if (!lf->gowner_before && lf->gowner_after) {
           cJSON_AddStringToObject(root, "gowner_after", lf->gowner_after);
       }
       if (lf->uname_before && lf->uname_after && (strcmp(lf->uname_before, lf->uname_after) != 0)) {
           cJSON_AddStringToObject(root, "uname_before", lf->uname_before);
           cJSON_AddStringToObject(root, "uname_after", lf->uname_after);
       } else if (!lf->uname_before && lf->uname_after) {
           cJSON_AddStringToObject(root, "uname_after", lf->uname_after);
       }
       if (lf->gname_before && lf->gname_after && (strcmp(lf->gname_before, lf->gname_after) != 0)) {
           cJSON_AddStringToObject(root, "gname_before", lf->gname_before);
           cJSON_AddStringToObject(root, "gname_after", lf->gname_after);
       } else if (!lf->gname_before && lf->gname_after) {
           cJSON_AddStringToObject(root, "gname_after", lf->gname_after);
       }
       if (lf->perm_before && lf->perm_after && lf->perm_before != lf->perm_after) {
           cJSON_AddNumberToObject(root, "perm_before", lf->perm_before);
           cJSON_AddNumberToObject(root, "perm_after", lf->perm_after);
       } else if (!lf->perm_before && lf->perm_after) {
           cJSON_AddNumberToObject(root, "perm_after", lf->perm_after);
       }
       if (lf->mtime_before && lf->mtime_after && (strcmp(lf->mtime_before, lf->mtime_after) != 0)) {
           cJSON_AddStringToObject(root, "mtime_before", lf->mtime_before);
           cJSON_AddStringToObject(root, "mtime_after", lf->mtime_after);
       } else if (!lf->mtime_before && lf->mtime_after) {
           cJSON_AddStringToObject(root, "mtime_after", lf->mtime_after);
       }
       if (lf->inode_before && lf->inode_after && (strcmp(lf->inode_before, lf->inode_after) != 0)) {
           cJSON_AddStringToObject(root, "inode_before", lf->inode_before);
           cJSON_AddStringToObject(root, "inode_after", lf->inode_after);
       } else if (!lf->inode_before && lf->inode_after) {
           cJSON_AddStringToObject(root, "inode_after", lf->inode_after);
       }
       if (lf->changed_content && lf->changed_content[0] != '\0') {
           cJSON_AddStringToObject(root, "diff", lf->changed_content);
       }
   }


   // RuleInfo
    if(lf->generated_rule){
        cJSON *rule;

        cJSON_AddItemToObject(root, "rule", rule = cJSON_CreateObject());

        if (lf->generated_rule->level) 
            cJSON_AddNumberToObject(rule, "level", lf->generated_rule->level);

        {
            const char *rule_comment = EventRuleComment(lf);

            if (rule_comment)
                cJSON_AddStringToObject(rule, "comment", rule_comment);
        }
        
        if (lf->generated_rule->sigid) 
            cJSON_AddNumberToObject(rule, "sidid", lf->generated_rule->sigid);
        
        if (lf->generated_rule->cve) 
            cJSON_AddStringToObject(rule, "cve", lf->generated_rule->cve);
        
        if (lf->generated_rule->info) 
            cJSON_AddStringToObject(rule, "info", lf->generated_rule->info);

        if (lf->generated_rule->frequency) 
            cJSON_AddNumberToObject(rule, "frequency", lf->generated_rule->frequency);

        if (lf->generated_rule->firedtimes) 
            cJSON_AddNumberToObject(rule, "firedtimes", lf->generated_rule->firedtimes);

        if (lf->generated_rule->group) {
            W_JSON_ParseGroups(root,lf,1);
        }

        if (lf->full_log && W_isRootcheck(root,1)) {
            W_JSON_ParseRootcheck(root,lf,1);
        }  

    }

    // DecoderInfo
    if(lf->decoder_info){
        cJSON *decoder;
        // Dynamic fields
        if (lf->decoder_info->fields) {
            for (i = 0; i < Config.decoder_order_size; i++) {
                if (lf->decoder_info->fields[i] && lf->fields[i]) {
                    cJSON_AddStringToObject(root, lf->decoder_info->fields[i], lf->fields[i]);
                }
            }
        }

        cJSON_AddItemToObject(root, "decoder", decoder = cJSON_CreateObject());

        if (lf->decoder_info->fts) 
            cJSON_AddNumberToObject(decoder, "fts", lf->decoder_info->fts);
        if (lf->decoder_info->accumulate) 
            cJSON_AddNumberToObject(decoder, "accumulate", lf->decoder_info->accumulate);

        if (lf->decoder_info->parent) 
            cJSON_AddStringToObject(decoder, "parent", lf->decoder_info->parent);
        if (lf->decoder_info->name) 
            cJSON_AddStringToObject(decoder, "name", lf->decoder_info->name);
        if (lf->decoder_info->ftscomment) 
            cJSON_AddStringToObject(decoder, "ftscomment", lf->decoder_info->ftscomment);

    }


    if (lf->full_log)
        cJSON_AddStringToObject(root, "full_log", lf->full_log);

    if(lf->year && strnlen(lf->mon, 4) && lf->day && strnlen(lf->hour, 10))
        W_JSON_ParseTimestamp(root, lf);

    W_JSON_ParseHostname(root, lf);
    W_JSON_ParseAgentIP(root, lf);

    if (lf->location)
       W_JSON_ParseLocation(root,lf,0);




    out = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    json_force_utf8(out);
    return out;
}
