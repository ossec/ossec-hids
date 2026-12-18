/*
 * Regression tests for Windows logcollector Low hardening findings:
 *  - ANT-2026-1SMSGDEF: win_format_event_source() sanitizes ':' in source names
 *  - ANT-2026-NSTNPCR6: update_bookmark() clears fp = NULL after fclose(fp)
 *  - ANT-2026-DO7L1N7Q: convert_windows_string() does not pass WC_ERR_INVALID_CHARS
 *  - ANT-2026-912XGC7L: get_message() accepts unresolved insert codes (15029-15031)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "shared.h"

typedef void *HKEY;
typedef unsigned long DWORD;
typedef unsigned char *LPBYTE;
typedef DWORD *LPDWORD;
typedef long LONG;

LONG RegOpenKeyEx(HKEY hKey, const char *lpSubKey, DWORD ulOptions,
                  DWORD samDesired, HKEY *phkResult)
{
    (void)hKey; (void)lpSubKey; (void)ulOptions; (void)samDesired; (void)phkResult;
    return -1;
}
LONG RegQueryValueEx(HKEY hKey, const char *lpValueName, LPDWORD lpReserved,
                     LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData)
{
    (void)hKey; (void)lpValueName; (void)lpReserved; (void)lpType; (void)lpData; (void)lpcbData;
    return -1;
}
LONG RegCloseKey(HKEY hKey)
{
    (void)hKey;
    return 0;
}

extern void win_format_event_source(char *source);

static int failures = 0;

static void expect(int cond, const char *desc)
{
    if (cond) {
        printf("  ok:   %s\n", desc);
    } else {
        printf("  FAIL: %s\n", desc);
        failures++;
    }
}

static int file_contains(const char *rel, const char *needle)
{
    const char *prefixes[] = { "", "src/", "../", NULL };
    char path[512];
    FILE *fp = NULL;
    long len;
    char *buf;
    int found = 0;
    int i;

    for (i = 0; prefixes[i] != NULL; i++) {
        snprintf(path, sizeof(path), "%s%s", prefixes[i], rel);
        fp = fopen(path, "rb");
        if (fp) {
            break;
        }
    }
    if (!fp) {
        return 0;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return 0;
    }
    len = ftell(fp);
    if (len < 0 || fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return 0;
    }
    buf = (char *)malloc((size_t)len + 1);
    if (!buf) {
        fclose(fp);
        return 0;
    }
    if (fread(buf, 1, (size_t)len, fp) != (size_t)len) {
        free(buf);
        fclose(fp);
        return 0;
    }
    buf[len] = '\0';
    fclose(fp);
    found = (strstr(buf, needle) != NULL);
    free(buf);
    return found;
}

int main(void)
{
    char src1[] = "Microsoft-Windows-Security-Auditing: Administrator: CORP: DC01";
    char src2[] = "Microsoft-Windows-Security-Auditing";
    char src3[] = ":::";
    char src4[] = "";
    char src5[] = "caf\xC3\xA9:host";

    printf("=== Windows Logcollector Low Hardening Regression Suite ===\n");

    /* 1. ANT-2026-1SMSGDEF: win_format_event_source() */
    win_format_event_source(NULL);
    win_format_event_source(src1);
    expect(strcmp(src1, "Microsoft-Windows-Security-Auditing_ Administrator_ CORP_ DC01") == 0,
           "win_format_event_source replaces ':' with '_' in forged source name");

    win_format_event_source(src2);
    expect(strcmp(src2, "Microsoft-Windows-Security-Auditing") == 0,
           "win_format_event_source leaves normal source names unchanged");

    win_format_event_source(src3);
    expect(strcmp(src3, "___") == 0,
           "win_format_event_source replaces consecutive colons");

    win_format_event_source(src4);
    expect(strcmp(src4, "") == 0,
           "win_format_event_source handles empty string");

    win_format_event_source(src5);
    expect(strcmp(src5, "caf\xC3\xA9_host") == 0,
           "win_format_event_source preserves UTF-8 multibyte bytes");

    expect(file_contains("logcollector/read_win_el.c", "win_format_event_source(source);"),
           "read_win_el.c sanitizes source before snprintf");
    expect(file_contains("logcollector/read_win_event_channel.c", "win_format_event_source(event.source);"),
           "read_win_event_channel.c sanitizes event.source before snprintf");

    /* 2. ANT-2026-NSTNPCR6: update_bookmark() double fclose fix */
    expect(file_contains("logcollector/read_win_event_channel.c", "fclose(fp);\n    fp = NULL;"),
           "update_bookmark() clears fp = NULL after fclose(fp)");

    /* 3. ANT-2026-DO7L1N7Q: lenient UTF-16 -> UTF-8 conversion */
    expect(!file_contains("logcollector/read_win_event_channel.c", "WC_ERR_INVALID_CHARS,"),
           "read_win_event_channel.c does not pass WC_ERR_INVALID_CHARS to WideCharToMultiByte");

    /* 4. ANT-2026-912XGC7L: unresolved insert codes accepted */
    expect(file_contains("logcollector/read_win_event_channel.c", "ERROR_EVT_UNRESOLVED_PARAMETER_INSERT") &&
           file_contains("logcollector/read_win_event_channel.c", "message_has_unresolved_insert("),
           "get_message() accepts unresolved insert codes from EvtFormatMessage");

    if (failures > 0) {
        printf("\nFAIL: %d check(s) failed\n", failures);
        return 1;
    }

    printf("\nPASS: issue_win_logcollector_low_hardening\n");
    return 0;
}
