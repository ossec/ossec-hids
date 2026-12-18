/* Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "shared.h"
#include "rootcheck.h"

#ifdef WIN32

/* Global variables */
HKEY rk_sub_tree;

/* Default values */
#define MAX_KEY_LENGTH   255
#define MAX_KEY         2048
#define MAX_VALUE_NAME 16383


/* Check if file has NTFS ADS */
int os_check_ads(const char *full_path)
{
    HANDLE file_h;
    WIN32_STREAM_ID sid;
    void *context = NULL;
    /* UTF-16 ":name:$DATA", sized as WIN32_FIND_STREAM_DATA.cStreamName */
    char stream_name[OS_ADS_STREAM_NAME_BYTES];
    char stream_text[OS_ADS_STREAM_NAME_TEXT];
    char final_name[PATH_MAX + OS_ADS_STREAM_NAME_TEXT + 2];
    DWORD dwRead, shs, dw1, dw2;

    /* Open file */
    file_h = CreateFile(full_path,
                        GENERIC_READ,
                        FILE_SHARE_READ,
                        NULL,
                        OPEN_EXISTING,
                        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_POSIX_SEMANTICS,
                        NULL);

    if (file_h == INVALID_HANDLE_VALUE) {
        return 0;
    }

    /* Zero memory */
    ZeroMemory(&sid, sizeof(WIN32_STREAM_ID));

    /* Get stream header size -- should be 20 bytes */
    shs = (LPBYTE)&sid.cStreamName - (LPBYTE)&sid + sid.dwStreamNameSize;

    while (1) {
        if (BackupRead(file_h, (LPBYTE) &sid, shs, &dwRead,
                       FALSE, FALSE, &context) == 0) {
            break;
        }
        if (dwRead == 0) {
            break;
        }

        /* Name size (bytes) comes from the file. BackupSeek cannot skip a
         * name, so stop if it does not fit (ANT-2026-R4SS008F). */
        if (!os_ads_stream_name_fits(sid.dwStreamNameSize)) {
            break;
        }

        stream_name[0] = '\0';
        if (BackupRead(file_h, (LPBYTE)stream_name,
                       sid.dwStreamNameSize,
                       &dwRead, FALSE, FALSE, &context)) {
            if (dwRead != 0) {
                char *tmp_pt;
                char op_msg[OS_MAXSTR + 1];

                /* Decode UTF-16LE stream name losslessly (ANT-2026-AOM61KMN). */
                os_ads_stream_name_text((const unsigned char *)stream_name,
                                        (size_t)dwRead,
                                        stream_text, sizeof(stream_text));

                /* Strip trailing :$DATA (or :<type>) from stream_text before
                 * combining with full_path so a drive-letter ':' is never cut. */
                if (stream_text[0] == ':') {
                    tmp_pt = strrchr(stream_text + 1, ':');
                    if (tmp_pt) {
                        *tmp_pt = '\0';
                    }
                }

                snprintf(final_name, sizeof(final_name), "%s%s",
                         full_path, stream_text);

                snprintf(op_msg, OS_MAXSTR, "NTFS Alternate data stream "
                         "found: '%s'. Possible hidden"
                         " content.",
                         final_name);
                notify_rk(ALERT_ROOTKIT_FOUND, op_msg);
            }
        }

        /* Get next */
        if (!BackupSeek(file_h, sid.Size.LowPart, sid.Size.HighPart,
                        &dw1, &dw2, &context)) {
            break;
        }
    }

    CloseHandle(file_h);
    return (0);
}

/* Get registry high level key */
char *__os_winreg_getkey(char *reg_entry)
{
    char *ret = NULL;
    char *tmp_str;

    /* Get only the sub tree first */
    tmp_str = strchr(reg_entry, '\\');
    if (tmp_str) {
        *tmp_str = '\0';
        ret = tmp_str + 1;
    }

    /* Set sub tree */
    if ((strcmp(reg_entry, "HKEY_LOCAL_MACHINE") == 0) ||
            (strcmp(reg_entry, "HKLM") == 0)) {
        rk_sub_tree = HKEY_LOCAL_MACHINE;
    } else if (strcmp(reg_entry, "HKEY_CLASSES_ROOT") == 0) {
        rk_sub_tree = HKEY_CLASSES_ROOT;
    } else if (strcmp(reg_entry, "HKEY_CURRENT_CONFIG") == 0) {
        rk_sub_tree = HKEY_CURRENT_CONFIG;
    } else if (strcmp(reg_entry, "HKEY_USERS") == 0) {
        rk_sub_tree = HKEY_USERS;
    } else if ((strcmp(reg_entry, "HKCU") == 0) ||
               (strcmp(reg_entry, "HKEY_CURRENT_USER") == 0)) {
        rk_sub_tree = HKEY_CURRENT_USER;
    } else {
        /* Set sub tree to null */
        rk_sub_tree = NULL;

        /* Return tmp_str to the previous value */
        if (tmp_str && (*tmp_str == '\0')) {
            *tmp_str = '\\';
        }
        return (NULL);
    }

    /* Check if ret has nothing else */
    if (ret && (*ret == '\0')) {
        ret = NULL;
    }

    /* Fixing tmp_str and the real name of the registry */
    if (tmp_str && (*tmp_str == '\0')) {
        *tmp_str = '\\';
    }

    return (ret);
}

/* Query the key and get the value of a specific entry */
int __os_winreg_querykey(HKEY hKey,
        __attribute__((unused))char *p_key,
        __attribute__((unused)) char *full_key_name,
                         char *reg_option, char *reg_value)
{
    int rc;
    DWORD i, j;

    /* Number of sub keys */
    DWORD subkey_count = 0;

    /* Number of values */
    DWORD value_count = 0;

    /* Variables for RegEnumValue */
    TCHAR value_buffer[MAX_VALUE_NAME + 2];
    unsigned char *data_buffer = NULL;
    size_t data_cap = MAX_VALUE_NAME + 1;
    DWORD value_size;
    DWORD data_size;

    /* Data type for RegEnumValue */
    DWORD data_type = 0;

    /* Storage var */
    char var_storage[MAX_VALUE_NAME + 1];

    /* Do not request the unused key class name; keys with long class names
     * (>= MAX_PATH) would fail with ERROR_MORE_DATA (ANT-2026-1P2UHD4U). */
    rc = RegQueryInfoKey(hKey, NULL, NULL, NULL,
                         &subkey_count, NULL, NULL, &value_count,
                         NULL, NULL, NULL, NULL);
    if (rc != ERROR_SUCCESS) {
        return (0);
    }

    /* Get values (if available) */
    if (value_count) {
        data_buffer = (unsigned char *)calloc(data_cap + 1, sizeof(unsigned char));
        if (!data_buffer) {
            return (0);
        }

        /* Clear the values for value_size and data_size */
        value_buffer[MAX_VALUE_NAME] = '\0';
        value_buffer[MAX_VALUE_NAME + 1] = '\0';
        var_storage[MAX_VALUE_NAME] = '\0';

        /* Get each value */
        for (i = 0; i < value_count; i++) {
            value_size = MAX_VALUE_NAME + 1;
            data_size = (DWORD)data_cap;

            value_buffer[0] = '\0';
            data_buffer[0] = '\0';
            var_storage[0] = '\0';

            rc = RegEnumValue(hKey, i, value_buffer, &value_size,
                              NULL, &data_type, (LPBYTE)data_buffer, &data_size);

            /* Grow data buffer on ERROR_MORE_DATA up to 1 MiB (ANT-2026-R5VQ2EQT) */
            if (rc == ERROR_MORE_DATA) {
                if (data_size > (DWORD)data_cap && data_size <= (1024 * 1024)) {
                    unsigned char *nbuf = (unsigned char *)realloc(data_buffer,
                                                                   (size_t)data_size + 1);
                    if (nbuf != NULL) {
                        data_buffer = nbuf;
                        data_cap = (size_t)data_size;
                        value_size = MAX_VALUE_NAME + 1;
                        data_size = (DWORD)data_cap;
                        rc = RegEnumValue(hKey, i, value_buffer, &value_size,
                                          NULL, &data_type, (LPBYTE)data_buffer,
                                          &data_size);
                    }
                }
                if (rc == ERROR_MORE_DATA) {
                    continue;
                }
            }

            if (rc == ERROR_NO_MORE_ITEMS) {
                break;
            }
            if (rc != ERROR_SUCCESS) {
                continue;
            }

            data_buffer[data_size] = '\0';

            /* Check if no value name is specified */
            if (value_buffer[0] == '\0') {
                value_buffer[0] = '@';
                value_buffer[1] = '\0';
            }

            /* Check if the entry name matches the reg_option */
            if (strcasecmp(value_buffer, reg_option) != 0) {
                continue;
            }

            /* If a value is not present and the option matches,
             * we can return ok
             */
            if (!reg_value) {
                free(data_buffer);
                return (1);
            }

            /* Write value into a string */
            switch (data_type) {
                    int size_available;

                case REG_SZ:
                case REG_EXPAND_SZ:
                    snprintf(var_storage, MAX_VALUE_NAME, "%.*s",
                             (int)(data_size > MAX_VALUE_NAME ? MAX_VALUE_NAME : data_size),
                             (const char *)data_buffer);
                    break;
                case REG_MULTI_SZ:
                    /* Printing multiple strings (bounded by data_size, ANT-2026-KAWIB2Q5) */
                    {
                        size_t off = 0;

                        size_available = MAX_VALUE_NAME - 3;
                        while (off < (size_t)data_size && data_buffer[off] != '\0') {
                            size_t slen = 0;

                            while (off + slen < (size_t)data_size &&
                                    data_buffer[off + slen] != '\0') {
                                slen++;
                            }
                            if (size_available > 2) {
                                size_t to_copy = (slen < (size_t)size_available)
                                                 ? slen : (size_t)size_available;
                                size_t cur_len = strlen(var_storage);

                                memcpy(var_storage + cur_len, data_buffer + off, to_copy);
                                var_storage[cur_len + to_copy] = '\0';
                                strncat(var_storage, " ", 2);
                                size_available = MAX_VALUE_NAME -
                                                 (int)(strlen(var_storage) + 2);
                            }
                            off += slen + 1;
                        }
                    }
                    break;
                case REG_DWORD:
                    {
                        DWORD dword_val = 0;

                        if (data_size >= sizeof(DWORD)) {
                            memcpy(&dword_val, data_buffer, sizeof(DWORD));
                        } else if (data_size > 0) {
                            memcpy(&dword_val, data_buffer, data_size);
                        }
                        snprintf(var_storage, MAX_VALUE_NAME,
                                 "%lx", (unsigned long)dword_val);
                    }
                    break;
                default:
                    size_available = MAX_VALUE_NAME - 2;
                    for (j = 0; j < data_size; j++) {
                        char tmp_c[12];

                        snprintf(tmp_c, 12, "%02x",
                                 (unsigned int)(unsigned char)data_buffer[j]);

                        if (size_available > 2) {
                            strncat(var_storage, tmp_c, size_available);
                            size_available = MAX_VALUE_NAME -
                                             (int)(strlen(var_storage) + 2);
                        }
                    }
                    break;
            }

            /* Check if value matches */
            if (pt_matches(var_storage, reg_value)) {
                free(data_buffer);
                return (1);
            }

            free(data_buffer);
            return (0);
        }

        free(data_buffer);
    }

    return (0);
}

/* Open the registry key (check both 64-bit and 32-bit views, ANT-2026-PLX947XP) */
int __os_winreg_open_key(char *subkey, char *full_key_name,
                         char *reg_option, char *reg_value)
{
    int i;
    const REGSAM views[2] = {
        KEY_READ | KEY_WOW64_64KEY,
        KEY_READ | KEY_WOW64_32KEY
    };

    for (i = 0; i < 2; i++) {
        HKEY oshkey = NULL;
        int found = 1;

        if (RegOpenKeyEx(rk_sub_tree, subkey, 0, views[i], &oshkey) != ERROR_SUCCESS) {
            continue;
        }

        if (reg_option) {
            found = __os_winreg_querykey(oshkey, subkey, full_key_name,
                                         reg_option, reg_value);
        }

        RegCloseKey(oshkey);
        if (found) {
            return (1);
        }
    }

    return (0);
}

/* Check if the entry is present in the registry */
int is_registry(char *entry_name, char *reg_option, char *reg_value)
{
    char *rk;

    rk = __os_winreg_getkey(entry_name);
    if (rk_sub_tree == NULL || rk == NULL) {
        merror(SK_INV_REG, ARGV0, entry_name);
        return (0);
    }

    if (__os_winreg_open_key(rk, entry_name, reg_option, reg_value) == 0) {
        return (0);
    }

    return (1);
}

#else

/* Non-Windows defs */
int os_check_ads(__attribute__((unused)) const char *full_path)
{
    return (0);
}
int is_registry(__attribute__((unused)) char *entry_name,
                __attribute__((unused)) char *reg_option,
                __attribute__((unused)) char *reg_value)
{
    return (0);
}

#endif /* !WIN32 */

int os_ads_stream_name_fits(size_t nbytes)
{
    return (nbytes <= (size_t)OS_ADS_STREAM_NAME_BYTES);
}

int os_ads_stream_name_text(const unsigned char *utf16, size_t nbytes,
                            char *out, size_t out_sz)
{
    size_t i;
    size_t pos = 0;

    if (!out || out_sz == 0) {
        return (0);
    }
    out[0] = '\0';

    if (!utf16 && nbytes > 0) {
        return (0);
    }

    for (i = 0; i + 1 < nbytes; i += 2) {
        unsigned int u = (unsigned int)utf16[i] | ((unsigned int)utf16[i + 1] << 8);

        if (u >= 0x20 && u <= 0x7e && u != '\\') {
            if (pos + 2 > out_sz) {
                out[pos] = '\0';
                return (0);
            }
            out[pos++] = (char)u;
        } else {
            int n;
            if (pos + 7 > out_sz) {
                out[pos] = '\0';
                return (0);
            }
            n = snprintf(out + pos, out_sz - pos, "\\u%04x", u);
            if (n != 6) {
                out[pos] = '\0';
                return (0);
            }
            pos += (size_t)n;
        }
    }

    out[pos] = '\0';
    return (1);
}


