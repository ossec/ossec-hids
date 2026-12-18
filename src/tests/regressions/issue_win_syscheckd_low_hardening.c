/*
 * Regression suite for the 12 Windows syscheckd Registry & Realtime Low
 * findings from the Anthropic OSS Scanner audit:
 *
 *  1. ANT-2026-1P2UHD4U: RegQueryInfoKeyW must not request unused class_name.
 *  2. ANT-2026-R5VQ2EQT: RegEnumValueW must grow on ERROR_MORE_DATA up to 1 MiB
 *                        and skip >1 MiB values instead of breaking.
 *  3. ANT-2026-9H0MKQF5: os_winreg_changed() must update syscheckregistry.db
 *                        in-place when a key's checksum changes.
 *  4. ANT-2026-8NMT3TFX: Enumerated subkeys must open with REG_OPTION_OPEN_LINK
 *                        except HKEY_LOCAL_MACHINE\Security\SAM.
 *  5. ANT-2026-4IROM7PR: Deleted keys emit -1, but unloaded HKEY_USERS\<SID>
 *                        hives must not trigger false Rule 597 deletions.
 *  6. ANT-2026-NW6LQ85K: Wide RegEnumKeyExW/RegOpenKeyExW/RegEnumValueW preserve
 *                        non-ASCII UTF-8 subkey and value names.
 *  7. ANT-2026-Z86U8DGZ: Deleting the last value of a key still hashes it.
 *  8. ANT-2026-3KA1NGQM: Embedded NUL in counted subkey names is rejected.
 *  9. ANT-2026-0OYTR9OM: '\n' / '\r' in key names is escaped in syscheckregistry.db.
 * 10. ANT-2026-ZDSWZKT7: Off-by-one buffer sizes (255+1 subkey, 16383+1 value).
 * 11. ANT-2026-KAWIB2Q5: Value type, full 4-byte REG_DWORD, embedded NULs, and
 *                        unterminated REG_MULTI_SZ hashed safely & unambiguously.
 * 12. ANT-2026-OT0004UB: Windows realtime clears CHECK_REALTIME after root watch.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/stat.h>

#include "shared.h"
#include "syscheck.h"
#include "winreg_path.h"

const char *__local_name = "issue-win-syscheckd-low-hardening";
syscheck_config syscheck;

static int failures = 0;

#define CHECK(cond, msg) do { \
        if (cond) { printf("  ok:   %s\n", msg); } \
        else { printf("  FAIL: %s\n", msg); failures++; } \
    } while (0)

/* ---- Captured SendMSG output ---- */
#define MAX_SENT 128
static char sent_msgs[MAX_SENT][4096];
static int sent_count = 0;

static void reset_sent(void)
{
    sent_count = 0;
}

int SendMSG(__attribute__((unused)) int queue, const char *message,
            __attribute__((unused)) const char *locmsg,
            __attribute__((unused)) char loc)
{
    if (strcmp(message, HC_SK_DB_COMPLETED) == 0) {
        return (0);
    }
    if (sent_count < MAX_SENT) {
        snprintf(sent_msgs[sent_count], sizeof(sent_msgs[sent_count]),
                 "%s", message);
        sent_count++;
    }
    return (0);
}

int StartMQ(__attribute__((unused)) const char *path,
            __attribute__((unused)) short int type)
{
    return (1);
}

/* ---- Minimal UTF-8 <-> UTF-16LE stand-ins (BMP) ---- */
static DWORD mock_last_error = 0;

DWORD GetLastError(void)
{
    return (mock_last_error);
}

int MultiByteToWideChar(__attribute__((unused)) UINT code_page,
                        __attribute__((unused)) DWORD flags,
                        LPCSTR src, int src_len,
                        LPWSTR dst, int dst_len)
{
    size_t slen = (src_len < 0) ? (strlen(src) + 1) : (size_t)src_len;
    size_t i = 0;
    int out = 0;

    while (i < slen) {
        unsigned char c = (unsigned char)src[i];
        uint32_t cp = 0;

        if (c < 0x80) {
            cp = c;
            i += 1;
        } else if ((c & 0xE0) == 0xC0 && i + 1 < slen) {
            cp = ((uint32_t)(c & 0x1F) << 6) | (uint32_t)(src[i + 1] & 0x3F);
            i += 2;
        } else if ((c & 0xF0) == 0xE0 && i + 2 < slen) {
            cp = ((uint32_t)(c & 0x0F) << 12) |
                 ((uint32_t)(src[i + 1] & 0x3F) << 6) |
                 (uint32_t)(src[i + 2] & 0x3F);
            i += 3;
        } else {
            cp = '?';
            i += 1;
        }

        if (dst != NULL) {
            if (out >= dst_len) {
                mock_last_error = ERROR_MORE_DATA;
                return (0);
            }
            dst[out] = (WCHAR)cp;
        }
        out++;
    }

    return (out);
}

int WideCharToMultiByte(__attribute__((unused)) UINT code_page,
                        __attribute__((unused)) DWORD flags,
                        LPCWSTR src, int src_len,
                        LPSTR dst, int dst_len,
                        __attribute__((unused)) LPCSTR default_char,
                        __attribute__((unused)) BOOL *used_default)
{
    int i;
    int out = 0;

    if (src_len < 0) {
        src_len = 0;
        while (src[src_len] != 0) {
            src_len++;
        }
        src_len++;
    }

    for (i = 0; i < src_len; i++) {
        uint16_t wc = src[i];
        if (wc < 0x80) {
            if (dst) {
                if (out + 1 > dst_len) {
                    mock_last_error = ERROR_MORE_DATA;
                    return (0);
                }
                dst[out] = (char)wc;
            }
            out += 1;
        } else if (wc < 0x800) {
            if (dst) {
                if (out + 2 > dst_len) {
                    mock_last_error = ERROR_MORE_DATA;
                    return (0);
                }
                dst[out] = (char)(0xC0 | (wc >> 6));
                dst[out + 1] = (char)(0x80 | (wc & 0x3F));
            }
            out += 2;
        } else {
            if (dst) {
                if (out + 3 > dst_len) {
                    mock_last_error = ERROR_MORE_DATA;
                    return (0);
                }
                dst[out] = (char)(0xE0 | (wc >> 12));
                dst[out + 1] = (char)(0x80 | ((wc >> 6) & 0x3F));
                dst[out + 2] = (char)(0x80 | (wc & 0x3F));
            }
            out += 3;
        }
    }

    return (out);
}

/* ---- In-memory mock Windows registry ---- */
typedef struct mock_val {
    WCHAR *name;
    DWORD name_len;
    DWORD type;
    BYTE *data;
    DWORD data_len;
} mock_val_t;

typedef struct mock_key {
    HKEY hive;
    WCHAR *name;            /* child name relative to parent (or full for root) */
    DWORD name_len;
    int is_symlink;
    int exists;
    int has_long_class;     /* triggers ERROR_MORE_DATA if class_name != NULL */
    struct mock_key *parent;
    struct mock_key *children[16];
    int nchildren;
    mock_val_t values[16];
    int nvalues;
} mock_key_t;

#define MAX_MOCK_KEYS 64
static mock_key_t mock_keys[MAX_MOCK_KEYS];
static int mock_key_count = 0;

/* Instrumentation */
static int saw_class_name_nonnull = 0;
static int saw_symlink_opened_with_open_link = 0;
static int saw_symlink_followed = 0;
static int saw_sam_opened_without_open_link = 0;
static int saw_nul_subkey_opened = 0;
static DWORD last_enum_key_bufsize = 0;
static DWORD last_enum_val_bufsize = 0;

static void mock_reset(void)
{
    int i, j;

    for (i = 0; i < mock_key_count; i++) {
        free(mock_keys[i].name);
        for (j = 0; j < mock_keys[i].nvalues; j++) {
            free(mock_keys[i].values[j].name);
            free(mock_keys[i].values[j].data);
        }
    }
    memset(mock_keys, 0, sizeof(mock_keys));
    mock_key_count = 0;
    saw_class_name_nonnull = 0;
    saw_symlink_opened_with_open_link = 0;
    saw_symlink_followed = 0;
    saw_sam_opened_without_open_link = 0;
    saw_nul_subkey_opened = 0;
    last_enum_key_bufsize = 0;
    last_enum_val_bufsize = 0;
}

static WCHAR *utf8_dup_w(const char *s, DWORD *out_len)
{
    int wlen = MultiByteToWideChar(CP_UTF8, 0, s, -1, NULL, 0);
    WCHAR *w = (WCHAR *)calloc((size_t)wlen + 1, sizeof(WCHAR));
    MultiByteToWideChar(CP_UTF8, 0, s, -1, w, wlen);
    if (out_len) {
        *out_len = (DWORD)(wlen > 0 ? wlen - 1 : 0);
    }
    return (w);
}

static mock_key_t *mock_add_root(HKEY hive, const char *path_utf8)
{
    mock_key_t *k = &mock_keys[mock_key_count++];
    k->hive = hive;
    k->name = utf8_dup_w(path_utf8, &k->name_len);
    k->exists = 1;
    return (k);
}

static mock_key_t *mock_add_child_w(mock_key_t *parent, const WCHAR *wname,
                                    DWORD wlen)
{
    mock_key_t *k = &mock_keys[mock_key_count++];
    k->hive = parent->hive;
    k->parent = parent;
    k->name = (WCHAR *)calloc((size_t)wlen + 1, sizeof(WCHAR));
    memcpy(k->name, wname, (size_t)wlen * sizeof(WCHAR));
    k->name_len = wlen;
    k->exists = 1;
    parent->children[parent->nchildren++] = k;
    return (k);
}

static mock_key_t *mock_add_child(mock_key_t *parent, const char *name_utf8)
{
    DWORD wlen = 0;
    WCHAR *w = utf8_dup_w(name_utf8, &wlen);
    mock_key_t *k = mock_add_child_w(parent, w, wlen);
    free(w);
    return (k);
}

static void mock_add_value_w(mock_key_t *k, const WCHAR *wname, DWORD wlen,
                             DWORD type, const void *data, DWORD data_len)
{
    mock_val_t *v = &k->values[k->nvalues++];
    v->name = (WCHAR *)calloc((size_t)wlen + 1, sizeof(WCHAR));
    if (wlen > 0) {
        memcpy(v->name, wname, (size_t)wlen * sizeof(WCHAR));
    }
    v->name_len = wlen;
    v->type = type;
    v->data_len = data_len;
    v->data = (BYTE *)calloc((size_t)data_len + 1, 1);
    if (data_len > 0 && data != NULL) {
        memcpy(v->data, data, data_len);
    }
}

static void mock_add_value(mock_key_t *k, const char *name_utf8,
                           DWORD type, const void *data, DWORD data_len)
{
    DWORD wlen = 0;
    WCHAR *w = utf8_dup_w(name_utf8, &wlen);
    mock_add_value_w(k, w, wlen, type, data, data_len);
    free(w);
}

static int is_hive_handle(HKEY h)
{
    return (h == HKEY_LOCAL_MACHINE || h == HKEY_USERS ||
            h == HKEY_CLASSES_ROOT || h == HKEY_CURRENT_CONFIG);
}

static int wbuf_eq_cstr(const WCHAR *a, DWORD alen, const WCHAR *b)
{
    DWORD i;
    for (i = 0; i < alen; i++) {
        if (b[i] == 0 || a[i] != b[i]) {
            return (0);
        }
    }
    return (b[alen] == 0);
}

static int wbuf_ci_eq_ascii(const WCHAR *a, DWORD alen, const char *b)
{
    DWORD i;
    for (i = 0; i < alen; i++) {
        unsigned char ca = (a[i] < 128) ? (unsigned char)a[i] : 0;
        unsigned char cb = (unsigned char)b[i];
        if (cb == 0) {
            return (0);
        }
        if (ca >= 'A' && ca <= 'Z') {
            ca = (unsigned char)(ca - 'A' + 'a');
        }
        if (cb >= 'A' && cb <= 'Z') {
            cb = (unsigned char)(cb - 'A' + 'a');
        }
        if (ca != cb) {
            return (0);
        }
    }
    return (b[alen] == '\0');
}

/* Mock Win32 registry APIs */
LONG RegOpenKeyExW(HKEY key, LPCWSTR subkey, DWORD options,
                   __attribute__((unused)) REGSAM access, PHKEY result)
{
    int i;

    if (is_hive_handle(key)) {
        /* Root open or direct lookup by full hive-relative path */
        for (i = 0; i < mock_key_count; i++) {
            mock_key_t *k = &mock_keys[i];
            if (k->parent == NULL && k->hive == key && k->exists &&
                    wbuf_eq_cstr(k->name, k->name_len, subkey)) {
                *result = (HKEY)k;
                return (ERROR_SUCCESS);
            }
        }
        /* Also allow opening nested mock key by reconstructing full relative path */
        for (i = 0; i < mock_key_count; i++) {
            mock_key_t *k = &mock_keys[i];
            char full[2048];
            char target[2048];
            mock_key_t *chain[16];
            int depth = 0, c;
            mock_key_t *cur = k;

            if (k->hive != key || !k->exists) {
                continue;
            }
            while (cur && depth < 16) {
                chain[depth++] = cur;
                cur = cur->parent;
            }
            full[0] = '\0';
            for (c = depth - 1; c >= 0; c--) {
                char seg[512];
                int n = WideCharToMultiByte(CP_UTF8, 0, chain[c]->name,
                                            (int)chain[c]->name_len,
                                            seg, (int)sizeof(seg) - 1,
                                            NULL, NULL);
                if (n < 0) {
                    n = 0;
                }
                seg[n] = '\0';
                if (full[0] != '\0') {
                    strncat(full, "\\", sizeof(full) - strlen(full) - 1);
                }
                strncat(full, seg, sizeof(full) - strlen(full) - 1);
            }
            {
                int tn = WideCharToMultiByte(CP_UTF8, 0, subkey, -1,
                                             target, (int)sizeof(target),
                                             NULL, NULL);
                if (tn > 0 && strcmp(full, target) == 0) {
                    *result = (HKEY)k;
                    return (ERROR_SUCCESS);
                }
            }
        }
        return (ERROR_FILE_NOT_FOUND);
    }

    /* Child open relative to parent mock_key_t */
    {
        mock_key_t *parent = (mock_key_t *)key;
        for (i = 0; i < parent->nchildren; i++) {
            mock_key_t *ch = parent->children[i];
            int has_nul = 0;
            DWORD k;

            for (k = 0; k < ch->name_len; k++) {
                if (ch->name[k] == 0) {
                    has_nul = 1;
                    break;
                }
            }
            if (has_nul && subkey[0] == ch->name[0]) {
                saw_nul_subkey_opened = 1;
            }
            if (ch->exists && wbuf_eq_cstr(ch->name, ch->name_len, subkey)) {
                if (wbuf_ci_eq_ascii(ch->name, ch->name_len, "SAM")) {
                    if ((options & REG_OPTION_OPEN_LINK) == 0) {
                        saw_sam_opened_without_open_link = 1;
                    }
                }
                if (ch->is_symlink) {
                    if (options & REG_OPTION_OPEN_LINK) {
                        saw_symlink_opened_with_open_link = 1;
                        /* When opened with REG_OPTION_OPEN_LINK, do not expose
                         * target's children (no loop!). */
                        *result = (HKEY)ch;
                        return (ERROR_SUCCESS);
                    } else {
                        saw_symlink_followed = 1;
                        *result = (HKEY)parent; /* loop back to parent! */
                        return (ERROR_SUCCESS);
                    }
                }
                *result = (HKEY)ch;
                return (ERROR_SUCCESS);
            }
        }
    }
    return (ERROR_FILE_NOT_FOUND);
}

LONG RegQueryInfoKeyW(HKEY key, LPWSTR class_name, LPDWORD class_size,
                      __attribute__((unused)) LPDWORD reserved,
                      LPDWORD subkeys,
                      __attribute__((unused)) LPDWORD max_subkey_len,
                      __attribute__((unused)) LPDWORD max_class_len,
                      LPDWORD values,
                      __attribute__((unused)) LPDWORD max_value_name_len,
                      __attribute__((unused)) LPDWORD max_value_len,
                      __attribute__((unused)) LPDWORD security_descriptor,
                      __attribute__((unused)) LPVOID last_write_time)
{
    mock_key_t *k = (mock_key_t *)key;

    if (class_name != NULL || class_size != NULL) {
        saw_class_name_nonnull = 1;
        if (k->has_long_class) {
            return (ERROR_MORE_DATA);
        }
    }

    if (subkeys) {
        *subkeys = k->is_symlink ? 0 : (DWORD)k->nchildren;
    }
    if (values) {
        *values = (DWORD)k->nvalues;
    }
    return (ERROR_SUCCESS);
}

LONG RegEnumKeyExW(HKEY key, DWORD index, LPWSTR name, LPDWORD name_size,
                   __attribute__((unused)) LPDWORD reserved,
                   __attribute__((unused)) LPWSTR class_name,
                   __attribute__((unused)) LPDWORD class_size,
                   __attribute__((unused)) LPVOID last_write_time)
{
    mock_key_t *k = (mock_key_t *)key;
    mock_key_t *ch;

    last_enum_key_bufsize = *name_size;
    if ((int)index >= k->nchildren) {
        return (ERROR_NO_MORE_ITEMS);
    }
    ch = k->children[index];
    if (*name_size < ch->name_len + 1) {
        return (ERROR_MORE_DATA);
    }
    memcpy(name, ch->name, (size_t)ch->name_len * sizeof(WCHAR));
    name[ch->name_len] = 0;
    *name_size = ch->name_len;
    return (ERROR_SUCCESS);
}

LONG RegEnumValueW(HKEY key, DWORD index, LPWSTR name, LPDWORD name_size,
                   __attribute__((unused)) LPDWORD reserved,
                   LPDWORD type, LPBYTE data, LPDWORD data_size)
{
    mock_key_t *k = (mock_key_t *)key;
    mock_val_t *v;

    last_enum_val_bufsize = *name_size;
    if ((int)index >= k->nvalues) {
        return (ERROR_NO_MORE_ITEMS);
    }
    v = &k->values[index];
    if (*name_size < v->name_len + 1) {
        *name_size = v->name_len + 1;
        return (ERROR_MORE_DATA);
    }
    if (type) {
        *type = v->type;
    }
    if (*data_size < v->data_len) {
        *data_size = v->data_len;
        return (ERROR_MORE_DATA);
    }
    if (v->name_len > 0) {
        memcpy(name, v->name, (size_t)v->name_len * sizeof(WCHAR));
    }
    name[v->name_len] = 0;
    *name_size = v->name_len;
    if (v->data_len > 0) {
        memcpy(data, v->data, v->data_len);
    }
    *data_size = v->data_len;
    return (ERROR_SUCCESS);
}

LONG RegCloseKey(__attribute__((unused)) HKEY key)
{
    return (ERROR_SUCCESS);
}

HMODULE GetModuleHandleA(__attribute__((unused)) LPCSTR module)
{
    return (NULL);
}

FARPROC GetProcAddress(__attribute__((unused)) HMODULE module,
                       __attribute__((unused)) LPCSTR name)
{
    return (NULL);
}

HANDLE GetCurrentProcess(void)
{
    return (NULL);
}

void Sleep(__attribute__((unused)) DWORD milliseconds)
{
}

/* External functions from syscheckd/win-registry.c */
extern void os_winreg_check(void);
extern int os_winreg_changed(char *key, char *md5, char *sha1);

/* Helper to read whole file */
static char *read_entire_file(const char *path)
{
    FILE *fp = fopen(path, "rb");
    long len;
    char *buf;

    if (!fp) {
        return (NULL);
    }
    fseek(fp, 0, SEEK_END);
    len = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    buf = (char *)calloc((size_t)len + 1, 1);
    if (len > 0) {
        (void)fread(buf, 1, (size_t)len, fp);
    }
    fclose(fp);
    return (buf);
}

static void setup_syscheck_roots(char **roots)
{
    if (syscheck.reg_fp != NULL) {
        fclose(syscheck.reg_fp);
        syscheck.reg_fp = NULL;
    }
    unlink("syscheck/syscheckregistry.db");
    unlink("syscheck/syscheck_sum.tmp");
    syscheck.registry = roots;
    syscheck.registry_arch = NULL;
    syscheck.registry_ignore = NULL;
    syscheck.registry_ignore_regex = NULL;
    syscheck.tsleep = 0;
    syscheck.sleep_after = 1000000;
    reset_sent();
}

static void test_class_symlink_nul_unicode_newline_offbyone(void)
{
    char root_a[] = "HKEY_LOCAL_MACHINE\\Software\\Audit";
    char root_sam[] = "HKEY_LOCAL_MACHINE\\Security";
    char *roots[] = { root_a, root_sam, NULL };
    mock_key_t *audit, *sec, *link_k, *sam_k, *uni_k, *nl_k, *max_k;
    WCHAR nul_w[3] = { 'b', 0, 'd' };
    WCHAR max_subkey_w[256];
    WCHAR max_val_w[16384];
    int i;
    char *db;

    mock_reset();
    setup_syscheck_roots(roots);

    audit = mock_add_root(HKEY_LOCAL_MACHINE, "Software\\Audit");
    audit->has_long_class = 1;
    mock_add_value(audit, "v1", REG_SZ, "hello", 5);

    /* Symlink child (ANT-2026-8NMT3TFX) */
    link_k = mock_add_child(audit, "LoopLink");
    link_k->is_symlink = 1;
    mock_add_value(link_k, "SymbolicLinkValue", REG_LINK, "target", 6);

    /* Embedded NUL child (ANT-2026-3KA1NGQM) */
    (void)mock_add_child_w(audit, nul_w, 3);

    /* Non-ASCII UTF-8 child + value (ANT-2026-NW6LQ85K) */
    uni_k = mock_add_child(audit, "Caf\xC3\xA9");
    mock_add_value(uni_k, "\xD0\xA2\xD0\xB5\xD1\x81\xD1\x82", REG_SZ, "ok", 2);

    /* Newline in key name (ANT-2026-0OYTR9OM) */
    nl_k = mock_add_child(audit, "Bad\nforged_md5 HKEY_LOCAL_MACHINE\\Fake");
    mock_add_value(nl_k, "k", REG_SZ, "v", 1);

    /* Max-length 255-WCHAR subkey + 16383-WCHAR value name (ANT-2026-ZDSWZKT7) */
    for (i = 0; i < 255; i++) {
        max_subkey_w[i] = 'A';
    }
    max_subkey_w[255] = 0;
    max_k = mock_add_child_w(audit, max_subkey_w, 255);
    for (i = 0; i < 16383; i++) {
        max_val_w[i] = 'V';
    }
    max_val_w[16383] = 0;
    mock_add_value_w(max_k, max_val_w, 16383, REG_SZ, "z", 1);

    /* HKLM\Security\SAM built-in link (ANT-2026-8NMT3TFX exception) */
    sec = mock_add_root(HKEY_LOCAL_MACHINE, "Security");
    sam_k = mock_add_child(sec, "SAM");
    mock_add_value(sam_k, "samv", REG_SZ, "1", 1);

    os_winreg_check();

    CHECK(saw_class_name_nonnull == 0,
          "ANT-2026-1P2UHD4U: RegQueryInfoKeyW called with NULL class_name");
    CHECK(saw_symlink_opened_with_open_link == 1 && saw_symlink_followed == 0,
          "ANT-2026-8NMT3TFX: enumerated symlink opened with REG_OPTION_OPEN_LINK");
    CHECK(saw_sam_opened_without_open_link == 1,
          "ANT-2026-8NMT3TFX: HKLM\\Security\\SAM opened without REG_OPTION_OPEN_LINK");
    CHECK(saw_nul_subkey_opened == 0,
          "ANT-2026-3KA1NGQM: subkey with embedded NUL skipped, never opened");
    CHECK(last_enum_key_bufsize == 256 && last_enum_val_bufsize == 16384,
          "ANT-2026-ZDSWZKT7: RegEnumKeyExW(256) and RegEnumValueW(16384) buffer sizes");

    db = read_entire_file("syscheck/syscheckregistry.db");
    CHECK(db != NULL, "syscheckregistry.db created");
    if (db) {
        CHECK(strstr(db, "HKEY_LOCAL_MACHINE\\Software\\Audit\\Caf\xC3\xA9\n") != NULL,
              "ANT-2026-NW6LQ85K: UTF-8 subkey preserved without '?' mangling");
        CHECK(strstr(db, "Bad\\nforged_md5 HKEY_LOCAL_MACHINE\\Fake\n") != NULL &&
              strstr(db, "\nforged_md5") == NULL,
              "ANT-2026-0OYTR9OM: newline in key name escaped to \\n (no forged line)");
        free(db);
    }
}

static void test_large_values_and_hashing_and_empty_and_revert(void)
{
    char root_a[] = "HKEY_LOCAL_MACHINE\\Software\\HashTest";
    char *roots[] = { root_a, NULL };
    mock_key_t *k;
    BYTE *big20k = (BYTE *)calloc(20000, 1);
    BYTE *huge2m = (BYTE *)calloc(2 * 1024 * 1024, 1);
    DWORD dw1 = 0x00000001U;
    DWORD dw2 = 0x01000001U;
    const char nul1[] = { 'o', 'k', '\0', 'a', 'a' };
    const char nul2[] = { 'o', 'k', '\0', 'b', 'b' };
    const char unterminated_multi[] = { 'x', 'y', 'z' };

    memset(big20k, 'B', 20000);
    memset(huge2m, 'H', 2 * 1024 * 1024);

    mock_reset();
    setup_syscheck_roots(roots);

    k = mock_add_root(HKEY_LOCAL_MACHINE, "Software\\HashTest");
    mock_add_value(k, "big20k", REG_BINARY, big20k, 20000);
    mock_add_value(k, "huge2m", REG_BINARY, huge2m, 2 * 1024 * 1024);
    mock_add_value(k, "tail", REG_DWORD, &dw1, sizeof(dw1));
    mock_add_value(k, "nulstr", REG_SZ, nul1, sizeof(nul1));
    mock_add_value(k, "multi", REG_MULTI_SZ, unterminated_multi, sizeof(unterminated_multi));

    /* Scan 1: baseline */
    os_winreg_check();
    CHECK(sent_count == 1, "baseline alert sent on first scan");

    /* Scan 2: unchanged -> 0 alerts */
    reset_sent();
    os_winreg_check();
    CHECK(sent_count == 0, "no alert when unchanged");

    /* Scan 3: change upper byte of REG_DWORD AFTER >1 MiB value */
    memcpy(k->values[2].data, &dw2, sizeof(dw2));
    reset_sent();
    os_winreg_check();
    CHECK(sent_count == 1,
          "ANT-2026-R5VQ2EQT + ANT-2026-KAWIB2Q5: upper DWORD byte after >1 MiB value detected");

    /* Scan 4: unchanged at new value -> 0 alerts (DB updated in-place!) */
    reset_sent();
    os_winreg_check();
    CHECK(sent_count == 0,
          "ANT-2026-9H0MKQF5: DB updated in-place so unchanged new state does not re-alert");

    /* Scan 5: revert back to dw1 -> MUST alert! */
    memcpy(k->values[2].data, &dw1, sizeof(dw1));
    reset_sent();
    os_winreg_check();
    CHECK(sent_count == 1,
          "ANT-2026-9H0MKQF5: revert back to original value triggers alert");

    /* Scan 6: change value type REG_SZ -> REG_EXPAND_SZ with same bytes */
    k->values[3].type = REG_EXPAND_SZ;
    reset_sent();
    os_winreg_check();
    CHECK(sent_count == 1,
          "ANT-2026-KAWIB2Q5: value type change REG_SZ -> REG_EXPAND_SZ detected");

    /* Scan 7: change bytes after embedded NUL in REG_EXPAND_SZ */
    memcpy(k->values[3].data, nul2, sizeof(nul2));
    reset_sent();
    os_winreg_check();
    CHECK(sent_count == 1,
          "ANT-2026-KAWIB2Q5: bytes after embedded NUL detected");

    /* Scan 8: delete ALL values (empty key) -> MUST alert! */
    k->nvalues = 0;
    reset_sent();
    os_winreg_check();
    CHECK(sent_count == 1,
          "ANT-2026-Z86U8DGZ: deleting last value of key triggers checksum change");

    free(big20k);
    free(huge2m);
}

static void test_delete_and_unloaded_hkey_users(void)
{
    char root_hklm[] = "HKEY_LOCAL_MACHINE\\Software\\DelTest";
    char root_hku[] = "HKEY_USERS";
    char *roots[] = { root_hklm, root_hku, NULL };
    mock_key_t *hklm_root, *child_gone, *hku_root, *sid_k, *sid_sub;
    int i, saw_gone = 0, saw_sid_del = 0;

    mock_reset();
    setup_syscheck_roots(roots);

    hklm_root = mock_add_root(HKEY_LOCAL_MACHINE, "Software\\DelTest");
    child_gone = mock_add_child(hklm_root, "Ephemeral");
    mock_add_value(child_gone, "v", REG_SZ, "1", 1);

    hku_root = mock_add_root(HKEY_USERS, "");
    sid_k = mock_add_child(hku_root, "S-1-5-21-999");
    sid_sub = mock_add_child(sid_k, "Software");
    mock_add_value(sid_sub, "v", REG_SZ, "1", 1);

    /* Scan 1: baseline both */
    os_winreg_check();

    /* Now delete Ephemeral AND unload user hive S-1-5-21-999 */
    child_gone->exists = 0;
    sid_k->exists = 0;
    sid_sub->exists = 0;

    reset_sent();
    os_winreg_check();

    for (i = 0; i < sent_count; i++) {
        if (strstr(sent_msgs[i], "-1 HKEY_LOCAL_MACHINE\\Software\\DelTest\\Ephemeral")) {
            saw_gone = 1;
        }
        if (strstr(sent_msgs[i], "-1 HKEY_USERS\\S-1-5-21-999\\Software")) {
            saw_sid_del = 1;
        }
    }

    CHECK(saw_gone == 1,
          "ANT-2026-4IROM7PR: deleted HKLM key emits -1 alert");
    CHECK(saw_sid_del == 0,
          "ANT-2026-4IROM7PR: unloaded HKEY_USERS\\<SID> subkey does NOT emit false -1");
}

static int source_has(const char *orig_cwd, const char *rel, const char *needle)
{
    char path[1024];
    char *buf;
    int found;

    snprintf(path, sizeof(path), "%s/%s", orig_cwd, rel);
    buf = read_entire_file(path);
    if (!buf) {
        return (0);
    }
    found = (strstr(buf, needle) != NULL);
    free(buf);
    return (found);
}

static void test_realtime_and_rootcheck_sources(const char *orig_cwd)
{
    CHECK(source_has(orig_cwd, "syscheckd/create_db.c", "opts &= ~CHECK_REALTIME;"),
          "ANT-2026-OT0004UB: create_db.c clears CHECK_REALTIME after Windows root watch");
    CHECK(source_has(orig_cwd, "syscheckd/run_realtime.c", "syscheck.opts[i] & ~CHECK_REALTIME"),
          "ANT-2026-OT0004UB: run_realtime.c clears CHECK_REALTIME on WIN32");
    CHECK(source_has(orig_cwd, "rootcheck/win-common.c", "RegQueryInfoKey(hKey, NULL, NULL, NULL"),
          "ANT-2026-1P2UHD4U: rootcheck/win-common.c drops unused class_name");
}

int main(void)
{
    char orig_cwd[512];
    char tmpdir[] = "/tmp/ossec-winreg-low-XXXXXX";

    printf("Windows syscheckd Low hardening regression (12 findings)\n");

    if (getcwd(orig_cwd, sizeof(orig_cwd)) == NULL) {
        fprintf(stderr, "getcwd failed\n");
        return (1);
    }
    if (mkdtemp(tmpdir) == NULL || chdir(tmpdir) != 0 || mkdir("syscheck", 0700) != 0) {
        fprintf(stderr, "temp dir setup failed\n");
        return (1);
    }

    test_class_symlink_nul_unicode_newline_offbyone();
    test_large_values_and_hashing_and_empty_and_revert();
    test_delete_and_unloaded_hkey_users();
    test_realtime_and_rootcheck_sources(orig_cwd);

    if (syscheck.reg_fp != NULL) {
        fclose(syscheck.reg_fp);
        syscheck.reg_fp = NULL;
    }
    unlink("syscheck/syscheckregistry.db");
    unlink("syscheck/syscheck_sum.tmp");
    rmdir("syscheck");
    (void)chdir(orig_cwd);
    rmdir(tmpdir);

    if (failures) {
        printf("%d failure(s)\n", failures);
        return (1);
    }
    printf("all checks passed\n");
    return (0);
}
