/*
 * Regression: Windows FIM ANSI best-fit aliasing and silent skip on non-ACP names
 *
 * CWE-176 / CWE-706 / CWE-754
 *
 * The Windows agent is built without -DUNICODE. On a system with ACP 1252:
 *   1. Scheduled scan (create_db.c) enumerates directories via ANSI
 *      opendir()/readdir(). Windows best-fit maps U+0141 ('Ł') to 'L',
 *      so "Łatin.txt" aliases an existing "Latin.txt" in syscheck.fp and
 *      only one file is monitored. Unmappable characters (e.g. Cyrillic
 *      "тест.txt") arrive as "????.txt", fail stat() with ENOENT, and are
 *      silently skipped.
 *   2. Realtime watcher (run_realtime.c) converts UTF-16 FILE_NOTIFY_INFORMATION
 *      names via WideCharToMultiByte(CP_ACP, 0, ..., NULL, NULL), producing
 *      the same best-fit collision and '?' silent drop.
 *
 * This regression compiles the real WIN32 syscheckd sources on Linux against an
 * in-memory UTF-16 filesystem stand-in that faithfully models Windows ACP 1252
 * best-fit and '?' substitution on ANSI APIs, while preserving exact UTF-16
 * identities on wide APIs (FindFirstFileW, _wstat, _wopen, _wfopen,
 * GetFileAttributesW, CreateFileW, WideCharToMultiByte(CP_UTF8)).
 *
 * Build (from src/ after make TARGET=server):
 *   make -f tests/regressions/Makefile issue_win_fim_unicode_paths
 *
 * Run:
 *   ./issue_win_fim_unicode_paths
 */

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "shared.h"
#include "syscheck.h"
#include "rootcheck/rootcheck.h"
#include "win_acl_op.h"

syscheck_config syscheck;
rkconfig rootcheck;

static int failures = 0;

#define CHECK(cond, msg) do { \
        if (cond) { printf("  ok:   %s\n", msg); } \
        else { printf("  FAIL: %s\n", msg); failures++; } \
    } while (0)

/* ---- Captured messages sent to manager ---- */
#define MAX_MSGS 128
static char sent_msgs[MAX_MSGS][OS_MAXSTR + 1];
static int sent_count = 0;

static void reset_sent(void)
{
    sent_count = 0;
}

static int find_sent_ending(const char *suffix, const char *must_not_start)
{
    int i;
    size_t slen = strlen(suffix);

    for (i = 0; i < sent_count; i++) {
        size_t mlen = strlen(sent_msgs[i]);
        if (must_not_start && strncmp(sent_msgs[i], must_not_start,
                                      strlen(must_not_start)) == 0) {
            continue;
        }
        if (mlen >= slen && strcmp(sent_msgs[i] + mlen - slen, suffix) == 0) {
            return i;
        }
    }
    return -1;
}

/* ---- Minimal stubs for symbols referenced by run_check.c / syscheckd ---- */
char *seechanges_addfile(const char *filename)
{
    (void)filename;
    return NULL;
}

char *seechanges_addfile_txn(const char *filename, seechanges_txn_t **txn)
{
    (void)filename;
    if (txn) {
        *txn = NULL;
    }
    return NULL;
}

void seechanges_txn_commit(seechanges_txn_t *txn)
{
    (void)txn;
}

void seechanges_txn_rollback(seechanges_txn_t *txn)
{
    (void)txn;
}

void seechanges_delfile(const char *filename)
{
    (void)filename;
}

void os_winreg_check(void) {}
void run_rk_check(void) {}
void send_log_msg(const char *msg) { (void)msg; }
int SendMSG(int queue, const char *message, const char *locmsg, char loc)
{
    (void)queue; (void)locmsg;
    if (loc == SYSCHECK_MQ && sent_count < MAX_MSGS) {
        snprintf(sent_msgs[sent_count], sizeof(sent_msgs[sent_count]), "%s", message);
        sent_count++;
    }
    return 0;
}
int StartMQ(const char *path, short int type)
{
    (void)path; (void)type;
    return 1;
}
short IsNFS(const char *dir_name)
{
    (void)dir_name;
    return 0;
}
void os_normalize_path(char *path)
{
    char *p;
    if (!path) {
        return;
    }
    for (p = path; *p != '\0'; p++) {
        if (*p == '\\') {
            *p = '/';
        }
    }
}

/* ---- In-memory UTF-16 virtual filesystem (modeled on Windows ACP 1252) ---- */

#define VFS_DIR_UTF8 "C:/monitored"
#define MAX_VFS_FILES 16

typedef struct {
    int present;
    WCHAR name[256];      /* leaf name in UTF-16 */
    char backing[256];    /* real temp file on host for hashing */
    char content[256];
} vfs_file;

static vfs_file vfs_files[MAX_VFS_FILES];
static int vfs_count = 0;
static char vfs_tmpdir[128];
static DWORD last_err = 0;
static DWORD fake_ticks = 1000;

/* Registered ReadDirectoryChangesW callback state */
static LPOVERLAPPED_COMPLETION_ROUTINE rt_cb = NULL;
static LPVOID rt_buf = NULL;
static DWORD rt_buflen = 0;
static LPOVERLAPPED rt_ov = NULL;

DWORD GetLastError(void) { return last_err; }
void SetLastError(DWORD err) { last_err = err; }
DWORD GetTickCount(void) { return fake_ticks; }
void Sleep(DWORD ms) { fake_ticks += ms; }
unsigned int GetACP(void) { return 1252u; }
HANDLE CreateEventA(LPVOID sa, BOOL manual, BOOL initial, LPCSTR name)
{
    (void)sa; (void)manual; (void)initial; (void)name;
    return (HANDLE)(uintptr_t)0x1001;
}
BOOL CloseHandle(HANDLE h) { (void)h; return TRUE; }
LPVOID LocalFree(LPVOID hMem) { free(hMem); return NULL; }
DWORD WaitForSingleObjectEx(HANDLE h, DWORD ms, BOOL alertable)
{
    (void)h; (void)alertable;
    fake_ticks += ms;
    return WAIT_TIMEOUT;
}
DWORD GetDriveTypeA(LPCSTR root) { (void)root; return DRIVE_FIXED; }
HMODULE GetModuleHandleA(LPCSTR module) { (void)module; return NULL; }
FARPROC GetProcAddress(HMODULE module, LPCSTR name) { (void)module; (void)name; return NULL; }
HANDLE GetCurrentProcess(void) { return (HANDLE)1; }

DWORD ExpandEnvironmentStringsW(LPCWSTR lpSrc, LPWSTR lpDst, DWORD nSize)
{
    /* Expand %ROOT% -> C:\caf<U+00E9> and %LBAR% -> C:\<U+0141>atin in UTF-16. */
    static const WCHAR tok_root[] = { '%', 'R', 'O', 'O', 'T', '%', 0 };
    static const WCHAR val_root[] = { 'C', ':', '\\', 'c', 'a', 'f', 0x00E9, 0 };
    static const WCHAR tok_lbar[] = { '%', 'L', 'B', 'A', 'R', '%', 0 };
    static const WCHAR val_lbar[] = { 'C', ':', '\\', 0x0141, 'a', 't', 'i', 'n', 0 };
    WCHAR tmp[512];
    size_t si = 0, di = 0;

    if (!lpSrc) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }

    while (lpSrc[si] != 0 && di + 1 < sizeof(tmp) / sizeof(tmp[0])) {
        const WCHAR *rep = NULL;
        size_t adv = 0;
        size_t k;

        for (k = 0; tok_root[k] != 0 && lpSrc[si + k] == tok_root[k]; k++) {}
        if (tok_root[k] == 0) {
            rep = val_root;
            adv = k;
        } else {
            for (k = 0; tok_lbar[k] != 0 && lpSrc[si + k] == tok_lbar[k]; k++) {}
            if (tok_lbar[k] == 0) {
                rep = val_lbar;
                adv = k;
            }
        }

        if (rep != NULL) {
            for (k = 0; rep[k] != 0 && di + 1 < sizeof(tmp) / sizeof(tmp[0]); k++) {
                tmp[di++] = rep[k];
            }
            si += adv;
        } else {
            tmp[di++] = lpSrc[si++];
        }
    }
    tmp[di++] = 0;

    if (lpDst != NULL && nSize >= (DWORD)di) {
        memcpy(lpDst, tmp, di * sizeof(WCHAR));
    }
    return (DWORD)di;
}

DWORD GetSecurityInfo(HANDLE handle, DWORD objType, SECURITY_INFORMATION secInfo,
                      PSID *ppsidOwner, PSID *ppsidGroup, LPVOID *ppDacl,
                      LPVOID *ppSacl, PSECURITY_DESCRIPTOR *ppSD)
{
    (void)handle; (void)objType; (void)secInfo;
    (void)ppsidGroup; (void)ppDacl; (void)ppSacl;
    if (ppsidOwner) {
        *ppsidOwner = (PSID)(uintptr_t)0x2001;
    }
    if (ppSD) {
        *ppSD = NULL;
    }
    return ERROR_SUCCESS;
}

BOOL ConvertSidToStringSidA(PSID sid, LPSTR *stringSid)
{
    (void)sid;
    if (stringSid) {
        *stringSid = strdup("S-1-5-18");
    }
    return TRUE;
}

static size_t wlen16(const WCHAR *s)
{
    size_t n = 0;
    while (s && s[n] != 0) {
        n++;
    }
    return n;
}

static int wcmp16_ci(const WCHAR *a, const WCHAR *b)
{
    size_t i = 0;
    while (a[i] != 0 && b[i] != 0) {
        WCHAR ca = a[i];
        WCHAR cb = b[i];
        if (ca == '\\') ca = '/';
        if (cb == '\\') cb = '/';
        if (ca >= 'A' && ca <= 'Z') ca = (WCHAR)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = (WCHAR)(cb - 'A' + 'a');
        if (ca != cb) {
            return (int)ca - (int)cb;
        }
        i++;
    }
    return (int)a[i] - (int)b[i];
}

/* Convert a UTF-16 code unit to CP1252 byte.
 * Models Windows ACP 1252:
 *   - 0x00..0xFF (except 0x80..0x9F): direct identity
 *   - U+0141 ('Ł'): best-fit maps to 'L' unless no_best_fit is set
 *   - Everything else (e.g. Cyrillic): unmappable -> '?'
 */
static char wchar_to_cp1252(WCHAR w, int no_best_fit, BOOL *used_default)
{
    if (w < 0x80u || (w >= 0xA0u && w <= 0xFFu)) {
        return (char)(unsigned char)w;
    }
    if (w == 0x0141u && !no_best_fit) {
        return 'L';
    }
    if (used_default) {
        *used_default = TRUE;
    }
    return '?';
}

int WideCharToMultiByte(unsigned int codePage, DWORD flags,
                        LPCWSTR wideStr, int wideLen,
                        LPSTR multiStr, int multiLen,
                        LPCSTR defaultChar, LPBOOL usedDefaultChar)
{
    int in_len;
    int i;
    int out = 0;
    BOOL used_def = FALSE;

    if (!wideStr) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (codePage == CP_UTF8) {
        if ((flags & WC_NO_BEST_FIT_CHARS) != 0) {
            SetLastError(ERROR_INVALID_FLAGS);
            return 0;
        }
        if (defaultChar != NULL || usedDefaultChar != NULL) {
            SetLastError(ERROR_INVALID_PARAMETER);
            return 0;
        }
    }

    in_len = (wideLen < 0) ? (int)wlen16(wideStr) + 1 : wideLen;

    for (i = 0; i < in_len; i++) {
        WCHAR w = wideStr[i];
        char tmp[4];
        int n = 0;

        if (codePage == CP_UTF8) {
            if (w >= 0xD800u && w <= 0xDFFFu) {
                if ((flags & WC_ERR_INVALID_CHARS) != 0) {
                    SetLastError(ERROR_NO_UNICODE_TRANSLATION);
                    return 0;
                }
                tmp[0] = (char)0xEF; tmp[1] = (char)0xBF; tmp[2] = (char)0xBD;
                n = 3;
            } else if (w < 0x80u) {
                tmp[0] = (char)w;
                n = 1;
            } else if (w < 0x800u) {
                tmp[0] = (char)(0xC0u | (w >> 6));
                tmp[1] = (char)(0x80u | (w & 0x3Fu));
                n = 2;
            } else {
                tmp[0] = (char)(0xE0u | (w >> 12));
                tmp[1] = (char)(0x80u | ((w >> 6) & 0x3Fu));
                tmp[2] = (char)(0x80u | (w & 0x3Fu));
                n = 3;
            }
        } else {
            tmp[0] = wchar_to_cp1252(w, (flags & WC_NO_BEST_FIT_CHARS) != 0,
                                     &used_def);
            n = 1;
        }

        if (multiLen > 0) {
            if (out + n > multiLen) {
                SetLastError(ERROR_INSUFFICIENT_BUFFER);
                return 0;
            }
            memcpy(multiStr + out, tmp, (size_t)n);
        }
        out += n;
    }

    if (usedDefaultChar) {
        *usedDefaultChar = used_def;
    }
    return out;
}

int MultiByteToWideChar(unsigned int codePage, DWORD flags,
                        LPCSTR multiStr, int multiLen,
                        LPWSTR wideStr, int wideLen)
{
    int in_len;
    int i = 0;
    int out = 0;

    if (!multiStr) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    in_len = (multiLen < 0) ? (int)strlen(multiStr) + 1 : multiLen;

    while (i < in_len) {
        unsigned char c = (unsigned char)multiStr[i];
        WCHAR w = 0;

        if (codePage == CP_UTF8) {
            if (c < 0x80u) {
                w = c;
                i += 1;
            } else if ((c & 0xE0u) == 0xC0u && i + 1 < in_len &&
                       ((unsigned char)multiStr[i + 1] & 0xC0u) == 0x80u) {
                unsigned int cp = ((unsigned int)(c & 0x1Fu) << 6) |
                                  ((unsigned int)((unsigned char)multiStr[i + 1] & 0x3Fu));
                if (cp < 0x80u && (flags & MB_ERR_INVALID_CHARS)) {
                    SetLastError(ERROR_NO_UNICODE_TRANSLATION);
                    return 0;
                }
                w = (WCHAR)cp;
                i += 2;
            } else if ((c & 0xF0u) == 0xE0u && i + 2 < in_len &&
                       ((unsigned char)multiStr[i + 1] & 0xC0u) == 0x80u &&
                       ((unsigned char)multiStr[i + 2] & 0xC0u) == 0x80u) {
                unsigned int cp = ((unsigned int)(c & 0x0Fu) << 12) |
                                  ((unsigned int)((unsigned char)multiStr[i + 1] & 0x3Fu) << 6) |
                                  ((unsigned int)((unsigned char)multiStr[i + 2] & 0x3Fu));
                if ((cp < 0x800u || (cp >= 0xD800u && cp <= 0xDFFFu)) &&
                        (flags & MB_ERR_INVALID_CHARS)) {
                    SetLastError(ERROR_NO_UNICODE_TRANSLATION);
                    return 0;
                }
                w = (WCHAR)cp;
                i += 3;
            } else {
                if (flags & MB_ERR_INVALID_CHARS) {
                    SetLastError(ERROR_NO_UNICODE_TRANSLATION);
                    return 0;
                }
                w = 0xFFFDu;
                i += 1;
            }
        } else {
            w = (WCHAR)c;
            i += 1;
        }

        if (wideLen > 0) {
            if (out >= wideLen) {
                SetLastError(ERROR_INSUFFICIENT_BUFFER);
                return 0;
            }
            wideStr[out] = w;
        }
        out++;
    }
    return out;
}

static void vfs_write_backing(vfs_file *vf, const char *content)
{
    FILE *fp = fopen(vf->backing, "wb");
    if (!fp) {
        perror("fopen backing");
        exit(2);
    }
    snprintf(vf->content, sizeof(vf->content), "%s", content);
    fwrite(content, 1, strlen(content), fp);
    fclose(fp);
}

static int vfs_add_file(const WCHAR *wname, const char *content)
{
    int idx = vfs_count++;
    vfs_file *vf = &vfs_files[idx];
    size_t n = wlen16(wname);

    vf->present = 1;
    memcpy(vf->name, wname, (n + 1) * sizeof(WCHAR));
    snprintf(vf->backing, sizeof(vf->backing), "%s/f%d.dat", vfs_tmpdir, idx);
    vfs_write_backing(vf, content);
    return idx;
}

/* Resolve a UTF-16 path. Returns:
 *   1 if it is the root directory C:/monitored
 *   2 if it matches a present file (sets *out_idx)
 *   0 otherwise
 */
static int vfs_resolve_w(const WCHAR *wpath, int *out_idx)
{
    WCHAR dir_w[64];
    size_t dlen;
    size_t plen;
    int i;

    MultiByteToWideChar(CP_UTF8, 0, VFS_DIR_UTF8, -1, dir_w, 64);
    dlen = wlen16(dir_w);
    plen = wlen16(wpath);

    /* Strip trailing slash */
    while (plen > 0 && (wpath[plen - 1] == '/' || wpath[plen - 1] == '\\')) {
        plen--;
    }

    if (plen == dlen) {
        WCHAR copy[64];
        memcpy(copy, wpath, plen * sizeof(WCHAR));
        copy[plen] = 0;
        if (wcmp16_ci(copy, dir_w) == 0) {
            return 1;
        }
        return 0;
    }

    if (plen > dlen + 1 && (wpath[dlen] == '/' || wpath[dlen] == '\\')) {
        WCHAR prefix[64];
        const WCHAR *leaf = wpath + dlen + 1;
        WCHAR leaf_copy[256];
        size_t llen = plen - (dlen + 1);

        if (llen >= 256) {
            return 0;
        }
        memcpy(prefix, wpath, dlen * sizeof(WCHAR));
        prefix[dlen] = 0;
        if (wcmp16_ci(prefix, dir_w) != 0) {
            return 0;
        }
        memcpy(leaf_copy, leaf, llen * sizeof(WCHAR));
        leaf_copy[llen] = 0;
        for (i = 0; i < vfs_count; i++) {
            if (vfs_files[i].present && wcmp16_ci(vfs_files[i].name, leaf_copy) == 0) {
                if (out_idx) {
                    *out_idx = i;
                }
                return 2;
            }
        }
    }
    return 0;
}

static int vfs_resolve_ansi(const char *path, int *out_idx)
{
    WCHAR wbuf[512];
    if (!path) {
        return 0;
    }
    if (MultiByteToWideChar(CP_ACP, 0, path, -1, wbuf, 512) <= 0) {
        return 0;
    }
    return vfs_resolve_w(wbuf, out_idx);
}

/* ---- Wide Win32 / CRT implementations ---- */

typedef struct {
    int index;
} wfind_handle;

static void fill_find_data(WIN32_FIND_DATAW *data, int idx)
{
    memset(data, 0, sizeof(*data));
    data->dwFileAttributes = FILE_ATTRIBUTE_ARCHIVE;
    memcpy(data->cFileName, vfs_files[idx].name,
           (wlen16(vfs_files[idx].name) + 1) * sizeof(WCHAR));
}

HANDLE FindFirstFileW(LPCWSTR pattern, LPWIN32_FIND_DATAW data)
{
    WCHAR dir_pat[64];
    size_t plen;
    wfind_handle *fh;
    int i;

    if (!pattern || !data) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }
    /* Expect C:/monitored/<star> or C:\monitored\<star> */
    plen = wlen16(pattern);
    if (plen < 2 || pattern[plen - 1] != '*' ||
            (pattern[plen - 2] != '/' && pattern[plen - 2] != '\\')) {
        SetLastError(ERROR_PATH_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    if (plen - 2 >= 64) {
        SetLastError(ERROR_PATH_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    memcpy(dir_pat, pattern, (plen - 2) * sizeof(WCHAR));
    dir_pat[plen - 2] = 0;
    if (vfs_resolve_w(dir_pat, NULL) != 1) {
        SetLastError(ERROR_PATH_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }

    for (i = 0; i < vfs_count; i++) {
        if (vfs_files[i].present) {
            fh = (wfind_handle *)calloc(1, sizeof(wfind_handle));
            fh->index = i + 1;
            fill_find_data(data, i);
            return (HANDLE)fh;
        }
    }
    SetLastError(ERROR_FILE_NOT_FOUND);
    return INVALID_HANDLE_VALUE;
}

BOOL FindNextFileW(HANDLE h, LPWIN32_FIND_DATAW data)
{
    wfind_handle *fh = (wfind_handle *)h;
    while (fh && fh->index < vfs_count) {
        int i = fh->index++;
        if (vfs_files[i].present) {
            fill_find_data(data, i);
            return TRUE;
        }
    }
    SetLastError(ERROR_NO_MORE_FILES);
    return FALSE;
}

BOOL FindClose(HANDLE h)
{
    free(h);
    return TRUE;
}

int _wstat(const WCHAR *path, struct stat *st)
{
    int idx = -1;
    int kind = vfs_resolve_w(path, &idx);

    if (kind == 1) {
        return stat(vfs_tmpdir, st);
    }
    if (kind == 2) {
        return stat(vfs_files[idx].backing, st);
    }
    errno = ENOENT;
    return -1;
}

int _wopen(const WCHAR *path, int flags, ...)
{
    int idx = -1;
    if (vfs_resolve_w(path, &idx) == 2) {
        return open(vfs_files[idx].backing, flags);
    }
    errno = ENOENT;
    return -1;
}

FILE *_wfopen(const WCHAR *path, const WCHAR *mode)
{
    int idx = -1;
    (void)mode;
    if (vfs_resolve_w(path, &idx) == 2) {
        return fopen(vfs_files[idx].backing, "rb");
    }
    errno = ENOENT;
    return NULL;
}

DWORD GetFileAttributesW(LPCWSTR path)
{
    int idx = -1;
    int kind = vfs_resolve_w(path, &idx);
    if (kind == 1) {
        return FILE_ATTRIBUTE_DIRECTORY;
    }
    if (kind == 2) {
        return FILE_ATTRIBUTE_ARCHIVE;
    }
    SetLastError(ERROR_FILE_NOT_FOUND);
    return INVALID_FILE_ATTRIBUTES;
}

HANDLE CreateFileW(LPCWSTR path, DWORD access, DWORD share, LPVOID sa,
                   DWORD disp, DWORD flags, HANDLE tmpl)
{
    int idx = -1;
    int kind;
    (void)access; (void)share; (void)sa; (void)disp; (void)flags; (void)tmpl;
    kind = vfs_resolve_w(path, &idx);
    if (kind == 1) {
        return (HANDLE)(uintptr_t)0x3001;
    }
    if (kind == 2) {
        return (HANDLE)(uintptr_t)(0x4000 + idx);
    }
    SetLastError(ERROR_FILE_NOT_FOUND);
    return INVALID_HANDLE_VALUE;
}

/* ---- ANSI Win32 / CRT shims (reproduce Windows ACP 1252 lossy behavior) ---- */

typedef struct {
    int index;
    struct dirent ent;
} ansi_dir;

DIR *winfim_opendir(const char *path)
{
    int idx = -1;
    int kind = vfs_resolve_ansi(path, &idx);
    if (kind == 1) {
        ansi_dir *ad = (ansi_dir *)calloc(1, sizeof(ansi_dir));
        ad->index = 0;
        return (DIR *)ad;
    }
    if (kind == 2) {
        errno = ENOTDIR;
        return NULL;
    }
    errno = ENOENT;
    return NULL;
}

struct dirent *winfim_readdir(DIR *dp)
{
    ansi_dir *ad = (ansi_dir *)dp;
    while (ad && ad->index < vfs_count) {
        int i = ad->index++;
        if (vfs_files[i].present) {
            memset(&ad->ent, 0, sizeof(ad->ent));
            WideCharToMultiByte(CP_ACP, 0, vfs_files[i].name, -1,
                                ad->ent.d_name, sizeof(ad->ent.d_name) - 1,
                                NULL, NULL);
            return &ad->ent;
        }
    }
    return NULL;
}

int winfim_closedir(DIR *dp)
{
    free(dp);
    return 0;
}

int winfim_stat(const char *path, struct stat *st)
{
    int idx = -1;
    int kind = vfs_resolve_ansi(path, &idx);
    if (kind == 1) {
        return stat(vfs_tmpdir, st);
    }
    if (kind == 2) {
        return stat(vfs_files[idx].backing, st);
    }
    errno = ENOENT;
    return -1;
}

int winfim_open(const char *path, int flags, ...)
{
    int idx = -1;
    if (vfs_resolve_ansi(path, &idx) == 2) {
        return open(vfs_files[idx].backing, flags);
    }
    errno = ENOENT;
    return -1;
}

FILE *winfim_fopen(const char *path, const char *mode)
{
    int idx = -1;
    if (vfs_resolve_ansi(path, &idx) == 2) {
        return fopen(vfs_files[idx].backing, mode);
    }
    errno = ENOENT;
    return NULL;
}

DWORD GetFileAttributesA(LPCSTR path)
{
    int idx = -1;
    int kind = vfs_resolve_ansi(path, &idx);
    if (kind == 1) {
        return FILE_ATTRIBUTE_DIRECTORY;
    }
    if (kind == 2) {
        return FILE_ATTRIBUTE_ARCHIVE;
    }
    SetLastError(ERROR_FILE_NOT_FOUND);
    return INVALID_FILE_ATTRIBUTES;
}

HANDLE CreateFileA(LPCSTR path, DWORD access, DWORD share, LPVOID sa,
                   DWORD disp, DWORD flags, HANDLE tmpl)
{
    int idx = -1;
    int kind;
    (void)access; (void)share; (void)sa; (void)disp; (void)flags; (void)tmpl;
    kind = vfs_resolve_ansi(path, &idx);
    if (kind == 1) {
        return (HANDLE)(uintptr_t)0x3001;
    }
    if (kind == 2) {
        return (HANDLE)(uintptr_t)(0x4000 + idx);
    }
    SetLastError(ERROR_FILE_NOT_FOUND);
    return INVALID_HANDLE_VALUE;
}

BOOL ReadDirectoryChangesW(HANDLE hDir, LPVOID buf, DWORD buflen,
                           BOOL watchSubtree, DWORD notifyFilter,
                           LPDWORD bytesReturned, LPOVERLAPPED overlapped,
                           LPOVERLAPPED_COMPLETION_ROUTINE completion)
{
    (void)hDir; (void)watchSubtree; (void)notifyFilter; (void)bytesReturned;
    rt_buf = buf;
    rt_buflen = buflen;
    rt_ov = overlapped;
    rt_cb = completion;
    return TRUE;
}

static void trigger_realtime_notify(const WCHAR *wname)
{
    PFILE_NOTIFY_INFORMATION pinfo = (PFILE_NOTIFY_INFORMATION)rt_buf;
    size_t n = wlen16(wname);
    DWORD bytes = (DWORD)(offsetof(FILE_NOTIFY_INFORMATION, FileName) +
                          n * sizeof(WCHAR));

    if (!rt_cb || !rt_buf || !rt_ov) {
        fprintf(stderr, "FAIL: ReadDirectoryChangesW callback not registered\n");
        failures++;
        return;
    }
    memset(rt_buf, 0, rt_buflen);
    pinfo->NextEntryOffset = 0;
    pinfo->Action = 3; /* FILE_ACTION_MODIFIED */
    pinfo->FileNameLength = (DWORD)(n * sizeof(WCHAR));
    memcpy(pinfo->FileName, wname, n * sizeof(WCHAR));
    rt_cb(ERROR_SUCCESS, bytes, rt_ov);
}

/* Extract MD5, SHA1, and SHA256 digest fields from a syscheck.fp cache record
 * ("+++++++size:perm:uid:gid:md5:sha1:sha256..."). Returns 0 on success. */
static int extract_cache_digests(const char *rec,
                                 char *md5, size_t md5_sz,
                                 char *sha1, size_t sha1_sz,
                                 char *sha256, size_t sha256_sz)
{
    const char *p = rec;
    int col = 0;
    const char *f[3] = { NULL, NULL, NULL };
    size_t flen[3] = { 0, 0, 0 };

    if (!rec) {
        return -1;
    }
    while (*p != '\0' && *p != '\n') {
        if (*p == ':') {
            col++;
            if (col >= 4 && col <= 6) {
                f[col - 4] = p + 1;
            }
        } else if (col >= 4 && col <= 6) {
            flen[col - 4]++;
        }
        p++;
    }
    if (!f[0] || !f[1] || !f[2] ||
            flen[0] == 0 || flen[1] == 0 || flen[2] == 0 ||
            flen[0] >= md5_sz || flen[1] >= sha1_sz || flen[2] >= sha256_sz) {
        return -1;
    }
    memcpy(md5, f[0], flen[0]);       md5[flen[0]] = '\0';
    memcpy(sha1, f[1], flen[1]);      sha1[flen[1]] = '\0';
    memcpy(sha256, f[2], flen[2]);    sha256[flen[2]] = '\0';
    return 0;
}

int main(void)
{
    static char *dirs[2];
    static int opts[2];
    static OSMatch *restricts[2];
    char tmpl[] = "/tmp/ossec-winfim-XXXXXX";
    char *td;
    char rm_cmd[256];

    /* Five test files in one monitored directory (ACP 1252):
     *   Latin.txt  -> ASCII L (U+004C)
     *   Łatin.txt  -> U+0141 (best-fit maps to 'L' on ACP 1252!)
     *   тест.txt   -> Cyrillic (unmappable on ACP 1252 -> "????.txt")
     *   café.txt   -> U+00E9 (representable in both CP1252 and UTF-8)
     *   normal.txt -> plain ASCII control
     */
    static const WCHAR w_latin[]  = { 'L','a','t','i','n','.','t','x','t', 0 };
    static const WCHAR w_lbar[]   = { 0x0141,'a','t','i','n','.','t','x','t', 0 };
    static const WCHAR w_cyril[]  = { 0x0442,0x0435,0x0441,0x0442,'.','t','x','t', 0 };
    static const WCHAR w_cafe[]   = { 'c','a','f',0x00E9,'.','t','x','t', 0 };
    static const WCHAR w_normal[] = { 'n','o','r','m','a','l','.','t','x','t', 0 };

    const char *p_latin  = "C:/monitored/Latin.txt";
    const char *p_lbar   = "C:/monitored/\xC5\x81" "atin.txt";
    const char *p_cyril  = "C:/monitored/\xD1\x82\xD0\xB5\xD1\x81\xD1\x82.txt";
    const char *p_cafe   = "C:/monitored/caf\xC3\xA9.txt";
    const char *p_normal = "C:/monitored/normal.txt";

    int idx_latin, idx_lbar, idx_cyril;

    printf("Windows FIM Unicode paths (scheduled scan, realtime, reconciliation)\n");

    td = mkdtemp(tmpl);
    if (!td) {
        perror("mkdtemp");
        return 1;
    }
    snprintf(vfs_tmpdir, sizeof(vfs_tmpdir), "%s", td);

    /* Equal-length payloads (20 bytes) so size differences cannot mask hash aliasing. */
    idx_latin = vfs_add_file(w_latin,  "legitimate-latin-v1\n");
    idx_lbar  = vfs_add_file(w_lbar,   "attacker---lbar--v1\n");
    idx_cyril = vfs_add_file(w_cyril,  "attacker--cyril--v1\n");
    (void)vfs_add_file(w_cafe,         "french-cafe-file-v1\n");
    (void)vfs_add_file(w_normal,       "plain-normal-fil-v1\n");
    (void)idx_latin;

    memset(&syscheck, 0, sizeof(syscheck));
    syscheck.queue = 1;
    dirs[0] = strdup(VFS_DIR_UTF8);
    dirs[1] = NULL;
    opts[0] = CHECK_MD5SUM | CHECK_SHA1SUM | CHECK_SHA256SUM |
              CHECK_SIZE | CHECK_PERM | CHECK_OWNER | CHECK_REALTIME;
    opts[1] = 0;
    restricts[0] = NULL;
    restricts[1] = NULL;
    syscheck.dir = dirs;
    syscheck.opts = opts;
    syscheck.filerestrict = restricts;
    syscheck.sleep_after = 1000;
    syscheck.tsleep = 0;

    /* 1. Scheduled baseline scan */
    printf("1. Scheduled baseline scan of 5 files (incl. U+0141 and Cyrillic):\n");
    reset_sent();
    create_db();

    CHECK(sent_count == 5, "all 5 files produce distinct baseline messages");
    CHECK(OSHash_Get(syscheck.fp, p_latin)  != NULL, "Latin.txt in syscheck.fp");
    CHECK(OSHash_Get(syscheck.fp, p_lbar)   != NULL, "U+0141 Łatin.txt has distinct UTF-8 key in syscheck.fp");
    CHECK(OSHash_Get(syscheck.fp, p_cyril)  != NULL, "Cyrillic тест.txt has UTF-8 key in syscheck.fp");
    CHECK(OSHash_Get(syscheck.fp, p_cafe)   != NULL, "café.txt has UTF-8 key in syscheck.fp");
    CHECK(OSHash_Get(syscheck.fp, p_normal) != NULL, "normal.txt in syscheck.fp");
    {
        const char *sum_latin = (const char *)OSHash_Get(syscheck.fp, p_latin);
        const char *sum_lbar  = (const char *)OSHash_Get(syscheck.fp, p_lbar);
        char l_md5[64], l_sha1[64], l_sha256[128];
        char u_md5[64], u_sha1[64], u_sha256[128];
        int ok_parse = (extract_cache_digests(sum_latin, l_md5, sizeof(l_md5),
                                              l_sha1, sizeof(l_sha1),
                                              l_sha256, sizeof(l_sha256)) == 0 &&
                        extract_cache_digests(sum_lbar, u_md5, sizeof(u_md5),
                                              u_sha1, sizeof(u_sha1),
                                              u_sha256, sizeof(u_sha256)) == 0);
        CHECK(ok_parse &&
              strcmp(l_md5, "xxx") != 0 && strcmp(u_md5, "xxx") != 0 &&
              strcmp(l_md5, u_md5) != 0 &&
              strcmp(l_sha1, u_sha1) != 0 &&
              strcmp(l_sha256, u_sha256) != 0,
              "equal-size Latin.txt and U+0141 Łatin.txt have distinct MD5/SHA1/SHA256 digests");
    }

    /* 2. Scheduled scan detects equal-length modification of U+0141 and Cyrillic */
    printf("2. Scheduled modification of U+0141 Łatin.txt and Cyrillic тест.txt:\n");
    /* Settle initial CHECK_OWNER cache entry (create_db stores numeric st_uid=0,
     * first run_dbcheck caches the Windows owner SID string). */
    run_dbcheck();
    vfs_write_backing(&vfs_files[idx_lbar],  "attacker---lbar--v2\n");
    vfs_write_backing(&vfs_files[idx_cyril], "attacker--cyril--v2\n");
    reset_sent();
    run_dbcheck();

    CHECK(find_sent_ending(p_lbar, "-1 ") >= 0,
          "scheduled scan alerts equal-length change on U+0141 Łatin.txt");
    CHECK(find_sent_ending(p_cyril, "-1 ") >= 0,
          "scheduled scan alerts equal-length change on Cyrillic тест.txt");
    CHECK(find_sent_ending(p_latin, NULL) < 0,
          "untouched Latin.txt is NOT mis-attributed a change");

    /* 3. Realtime notifications with UTF-16 FILE_NOTIFY_INFORMATION (equal-length change) */
    printf("3. Realtime watcher (RTCallBack) for U+0141 Łatin.txt and Cyrillic тест.txt:\n");
    vfs_write_backing(&vfs_files[idx_lbar],  "attacker---lbar--v3\n");
    vfs_write_backing(&vfs_files[idx_cyril], "attacker--cyril--v3\n");
    reset_sent();
    trigger_realtime_notify(w_lbar);
    trigger_realtime_notify(w_cyril);
    fake_ticks += 5000;
    realtime_pending_process();

    CHECK(find_sent_ending(p_lbar, "-1 ") >= 0,
          "realtime watcher alerts change on U+0141 Łatin.txt");
    CHECK(find_sent_ending(p_cyril, "-1 ") >= 0,
          "realtime watcher alerts change on Cyrillic тест.txt");
    CHECK(find_sent_ending(p_latin, NULL) < 0,
          "realtime U+0141 event does NOT alias Latin.txt");

    /* 4. Deletion reconciliation removes only U+0141 Łatin.txt */
    printf("4. Deletion reconciliation of U+0141 Łatin.txt:\n");
    vfs_files[idx_lbar].present = 0;
    reset_sent();
    run_dbcheck();

    {
        char del_lbar[256];
        snprintf(del_lbar, sizeof(del_lbar), "-1 %s", p_lbar);
        CHECK(find_sent_ending(del_lbar, NULL) >= 0,
              "deletion of U+0141 Łatin.txt emits -1 alert for UTF-8 path");
    }
    CHECK(OSHash_Get(syscheck.fp, p_lbar) == NULL,
          "deleted U+0141 Łatin.txt removed from syscheck.fp");
    CHECK(OSHash_Get(syscheck.fp, p_latin) != NULL,
          "sibling Latin.txt remains monitored in syscheck.fp");

    /* 5. Invalid UTF-16 lone surrogate in RTCallBack must be rejected cleanly */
    printf("5. Invalid UTF-16 surrogate in realtime notification:\n");
    {
        static const WCHAR w_bad[] = { 0xD800, '.', 't', 'x', 't', 0 };
        reset_sent();
        trigger_realtime_notify(w_bad);
        fake_ticks += 5000;
        realtime_pending_process();
        CHECK(sent_count == 0,
              "lone UTF-16 surrogate in RTCallBack produces no alert or empty-path enqueue");
    }

    /* 6. UTF-8 <-> UTF-16 helpers: legacy CP1252 config fallback & embedded NUL */
    printf("6. UTF-8/UTF-16 helper edge cases:\n");
    {
        /* Legacy CP1252 "C:/caf\xE9" -> UTF-8 "C:/caf\xC3\xA9" */
        char *u = os_win_ensure_utf8("C:/caf\xE9");
        CHECK(u != NULL && strcmp(u, "C:/caf\xC3\xA9") == 0,
              "os_win_ensure_utf8 converts legacy CP1252 path to UTF-8");
        free(u);

        /* Valid UTF-8 stays intact */
        u = os_win_ensure_utf8("C:/\xC5\x81" "atin.txt");
        CHECK(u != NULL && strcmp(u, "C:/\xC5\x81" "atin.txt") == 0,
              "os_win_ensure_utf8 preserves valid UTF-8 path");
        free(u);

        /* Embedded NUL in counted UTF-16 buffer rejected */
        {
            static const WCHAR w_nul[] = { 'a', 0, 'b' };
            char out[32];
            CHECK(os_win_wide_to_utf8(w_nul, 3, out, sizeof(out)) < 0,
                  "os_win_wide_to_utf8 rejects embedded NUL in counted buffer");
        }

        /* Wide environment expansion avoids ACP+UTF-8 mojibake */
        {
            char exp[256];
            CHECK(os_win_expand_env_utf8("%ROOT%/\xC3\xA9", exp, sizeof(exp)) == 0 &&
                  strcmp(exp, "C:\\caf\xC3\xA9/\xC3\xA9") == 0,
                  "os_win_expand_env_utf8 expands env var + UTF-8 suffix without mojibake");
            CHECK(os_win_expand_env_utf8("%LBAR%/sub", exp, sizeof(exp)) == 0 &&
                  strcmp(exp, "C:\\\xC5\x81" "atin/sub") == 0,
                  "os_win_expand_env_utf8 preserves non-ACP U+0141 in env var value");
        }
    }

    /* 7. nodiff / nodiff_regex config must store UTF-8 so runtime UTF-8
     * paths match (same conversion path as ignore/directories). */
    printf("7. nodiff config UTF-8 conversion:\n");
    {
        /* Legacy CP1252 nodiff entry for café.txt (E9) -> UTF-8 C3 A9 */
        char *utf8_nd = os_win_ensure_utf8("C:/monitored/caf\xE9.txt");
        OSMatch *nd_re = NULL;

        CHECK(utf8_nd != NULL && strcmp(utf8_nd, p_cafe) == 0,
              "nodiff CP1252 café.txt converts to UTF-8 runtime path");

        os_calloc(2, sizeof(char *), syscheck.nodiff);
        syscheck.nodiff[0] = utf8_nd;
        syscheck.nodiff[1] = NULL;
        CHECK(syscheck_path_under(p_cafe, syscheck.nodiff[0]) != 0,
              "UTF-8 café.txt matches converted nodiff entry via syscheck_path_under");
        CHECK(syscheck_path_under(p_latin, syscheck.nodiff[0]) == 0,
              "unrelated Latin.txt does not match café.txt nodiff entry");

        /* Env-expanded nodiff with non-ACP U+0141 (Ł) */
        {
            char exp[256];
            char *store_lbar = NULL;

            CHECK(os_win_expand_env_utf8("%LBAR%/secret.txt", exp, sizeof(exp)) == 0,
                  "nodiff env expand preserves U+0141 in %LBAR%");
            store_lbar = os_win_ensure_utf8(exp);
            CHECK(store_lbar != NULL &&
                  strcmp(store_lbar, "C:\\\xC5\x81" "atin/secret.txt") == 0,
                  "nodiff env+ensure yields UTF-8 path with U+0141");
            free(store_lbar);
        }

        /* nodiff_regex compiled from UTF-8 pattern matches UTF-8 path */
        os_calloc(1, sizeof(OSMatch), nd_re);
        CHECK(OSMatch_Compile(p_cafe, nd_re, 0) != 0,
              "nodiff_regex compiles UTF-8 café pattern");
        CHECK(OSMatch_Execute(p_cafe, strlen(p_cafe), nd_re) != 0,
              "nodiff_regex UTF-8 pattern matches café.txt runtime path");
        CHECK(OSMatch_Execute(p_latin, strlen(p_latin), nd_re) == 0,
              "nodiff_regex UTF-8 café pattern does not match Latin.txt");
        OSMatch_FreePattern(nd_re);
        free(nd_re);

        free(syscheck.nodiff[0]);
        free(syscheck.nodiff);
        syscheck.nodiff = NULL;
    }

    snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf '%s'", vfs_tmpdir);
    if (system(rm_cmd) != 0) {
        /* best effort cleanup */
    }
    free(dirs[0]);

    if (failures) {
        printf("\nFAIL: %d check(s) failed\n", failures);
        return 1;
    }
    printf("\nPASS: Windows FIM Unicode paths\n");
    return 0;
}
