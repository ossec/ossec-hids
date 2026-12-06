/* Stand-in Windows SDK header for host-compiled Windows FIM regression tests.
 * Keeps real Linux libc headers intact; when WINFIM_STANDIN_INTERCEPT is defined
 * (when compiling syscheckd sources under -DWIN32), redirects ANSI filesystem calls
 * to the in-memory CP1252/UTF-16 stand-in in issue_win_fim_unicode_paths.c.
 */
#ifndef WINFIM_STANDIN_WINDOWS_H
#define WINFIM_STANDIN_WINDOWS_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/stat.h>
#include <dirent.h>

#define __int32 int
#define __cdecl
#define __stdcall
#define __declspec(x)
#define WINAPI
#define CALLBACK

/* headers/shared.h typedefs these under WIN32; keep off glibc names. */
#define uid_t win32_uid_t
#define gid_t win32_gid_t
#define socklen_t win32_socklen_t

typedef uint8_t BYTE, *LPBYTE;
typedef uint16_t WORD;
typedef uint16_t WCHAR, *LPWSTR;
typedef const uint16_t *LPCWSTR;
typedef uint32_t DWORD, *LPDWORD;
typedef int32_t LONG;
typedef int BOOL, *PBOOL, *LPBOOL;
typedef char TCHAR, *LPSTR;
typedef const char *LPCSTR;
typedef void *LPVOID, *HANDLE, *HMODULE, *HKEY, *PSID, *PSECURITY_DESCRIPTOR;
typedef LPVOID LPSECURITY_ATTRIBUTES;
typedef const void *LPCVOID;
typedef HKEY *PHKEY;
typedef DWORD REGSAM;
typedef DWORD SECURITY_INFORMATION;
typedef intptr_t (*FARPROC)(void);
typedef DWORD (*LPTHREAD_START_ROUTINE)(LPVOID);

#define TEXT(x) x

#define TRUE 1
#define FALSE 0
#ifndef MAX_PATH
#define MAX_PATH 260
#endif
#define INFINITE 0xFFFFFFFFu

#define INVALID_HANDLE_VALUE ((HANDLE)(intptr_t)-1)
#define INVALID_FILE_ATTRIBUTES ((DWORD)0xFFFFFFFFu)

#define ERROR_SUCCESS 0u
#define ERROR_FILE_NOT_FOUND 2u
#define ERROR_PATH_NOT_FOUND 3u
#define ERROR_INVALID_HANDLE 6u
#define ERROR_NOT_ENOUGH_MEMORY 8u
#define ERROR_NO_MORE_FILES 18u
#define ERROR_INVALID_PARAMETER 87u
#define ERROR_INSUFFICIENT_BUFFER 122u
#define ERROR_INVALID_FLAGS 1004u
#define ERROR_NOTIFY_ENUM_DIR 1022u
#define ERROR_NO_UNICODE_TRANSLATION 1113u
#define ERROR_OPERATION_ABORTED 995u
#define ERROR_NOTIFY_CLEANUP 1021u

#define CP_ACP 0u
#define CP_UTF8 65001u
#define MB_ERR_INVALID_CHARS 0x00000008u
#define WC_NO_BEST_FIT_CHARS 0x00000400u
#define WC_ERR_INVALID_CHARS 0x00000080u

#define FILE_ATTRIBUTE_DIRECTORY 0x00000010u
#define FILE_ATTRIBUTE_ARCHIVE 0x00000020u
#define FILE_ATTRIBUTE_NORMAL 0x00000080u
#define FILE_ATTRIBUTE_REPARSE_POINT 0x00000400u

#define GENERIC_READ 0x80000000u
#define FILE_LIST_DIRECTORY 0x00000001u
#define FILE_SHARE_READ 0x00000001u
#define FILE_SHARE_WRITE 0x00000002u
#define FILE_SHARE_DELETE 0x00000004u
#define OPEN_EXISTING 3u
#define FILE_FLAG_BACKUP_SEMANTICS 0x02000000u
#define FILE_FLAG_OVERLAPPED 0x40000000u

#define FILE_NOTIFY_CHANGE_FILE_NAME 0x00000001u
#define FILE_NOTIFY_CHANGE_DIR_NAME 0x00000002u
#define FILE_NOTIFY_CHANGE_ATTRIBUTES 0x00000004u
#define FILE_NOTIFY_CHANGE_SIZE 0x00000008u
#define FILE_NOTIFY_CHANGE_LAST_WRITE 0x00000010u
#define FILE_NOTIFY_CHANGE_SECURITY 0x00000100u

#define DRIVE_UNKNOWN 0u
#define DRIVE_FIXED 3u
#define DRIVE_REMOTE 4u

#define SE_FILE_OBJECT 1u
#define OWNER_SECURITY_INFORMATION 0x00000001u
#define DACL_SECURITY_INFORMATION 0x00000004u

#define WAIT_OBJECT_0 0u
#define WAIT_TIMEOUT 258u
#define WAIT_FAILED 0xFFFFFFFFu

typedef struct _OVERLAPPED {
    uintptr_t Internal;
    uintptr_t InternalHigh;
    DWORD Offset;
    DWORD OffsetHigh;
    HANDLE hEvent;
} OVERLAPPED, *LPOVERLAPPED;

typedef struct _FILE_NOTIFY_INFORMATION {
    DWORD NextEntryOffset;
    DWORD Action;
    DWORD FileNameLength;
    WCHAR FileName[1];
} FILE_NOTIFY_INFORMATION, *PFILE_NOTIFY_INFORMATION;

typedef struct _FILETIME {
    DWORD dwLowDateTime;
    DWORD dwHighDateTime;
} FILETIME;

typedef struct _WIN32_FIND_DATAW {
    DWORD dwFileAttributes;
    FILETIME ftCreationTime;
    FILETIME ftLastAccessTime;
    FILETIME ftLastWriteTime;
    DWORD nFileSizeHigh;
    DWORD nFileSizeLow;
    DWORD dwReserved0;
    DWORD dwReserved1;
    WCHAR cFileName[MAX_PATH];
    WCHAR cAlternateFileName[14];
} WIN32_FIND_DATAW, *LPWIN32_FIND_DATAW;

typedef void (CALLBACK *LPOVERLAPPED_COMPLETION_ROUTINE)(
    DWORD dwErrorCode, DWORD dwNumberOfBytesTransfered, LPOVERLAPPED lpOverlapped);

DWORD GetLastError(void);
void SetLastError(DWORD err);
DWORD GetTickCount(void);
void Sleep(DWORD ms);
HANDLE CreateEventA(LPVOID sa, BOOL manual, BOOL initial, LPCSTR name);
#define CreateEvent CreateEventA
BOOL CloseHandle(HANDLE h);
LPVOID LocalFree(LPVOID hMem);
DWORD WaitForSingleObjectEx(HANDLE h, DWORD ms, BOOL alertable);
DWORD GetDriveTypeA(LPCSTR root);
#define GetDriveType GetDriveTypeA
HMODULE GetModuleHandleA(LPCSTR module);
#define GetModuleHandle GetModuleHandleA
FARPROC GetProcAddress(HMODULE module, LPCSTR name);
HANDLE GetCurrentProcess(void);
unsigned int GetACP(void);

DWORD GetFileAttributesA(LPCSTR path);
DWORD GetFileAttributesW(LPCWSTR path);
#define GetFileAttributes GetFileAttributesA

HANDLE CreateFileA(LPCSTR path, DWORD access, DWORD share, LPVOID sa,
                   DWORD disp, DWORD flags, HANDLE tmpl);
HANDLE CreateFileW(LPCWSTR path, DWORD access, DWORD share, LPVOID sa,
                   DWORD disp, DWORD flags, HANDLE tmpl);
#define CreateFile CreateFileA

HANDLE FindFirstFileW(LPCWSTR pattern, LPWIN32_FIND_DATAW data);
BOOL FindNextFileW(HANDLE h, LPWIN32_FIND_DATAW data);
BOOL FindClose(HANDLE h);

BOOL ReadDirectoryChangesW(HANDLE hDir, LPVOID buf, DWORD buflen,
                           BOOL watchSubtree, DWORD notifyFilter,
                           LPDWORD bytesReturned, LPOVERLAPPED overlapped,
                           LPOVERLAPPED_COMPLETION_ROUTINE completion);

int WideCharToMultiByte(unsigned int codePage, DWORD flags,
                        LPCWSTR wideStr, int wideLen,
                        LPSTR multiStr, int multiLen,
                        LPCSTR defaultChar, LPBOOL usedDefaultChar);
int MultiByteToWideChar(unsigned int codePage, DWORD flags,
                        LPCSTR multiStr, int multiLen,
                        LPWSTR wideStr, int wideLen);
DWORD ExpandEnvironmentStringsW(LPCWSTR lpSrc, LPWSTR lpDst, DWORD nSize);

DWORD GetSecurityInfo(HANDLE handle, DWORD objType, SECURITY_INFORMATION secInfo,
                      PSID *ppsidOwner, PSID *ppsidGroup, LPVOID *ppDacl,
                      LPVOID *ppSacl, PSECURITY_DESCRIPTOR *ppSD);
BOOL ConvertSidToStringSidA(PSID sid, LPSTR *stringSid);
#define ConvertSidToStringSid ConvertSidToStringSidA

/* Wide CRT stand-ins matching MinGW MSVCRT prototypes. */
int _wstat(const WCHAR *path, struct stat *st);
int _wopen(const WCHAR *path, int flags, ...);
FILE *_wfopen(const WCHAR *path, const WCHAR *mode);

/* ANSI filesystem shims for compiling unmodified syscheckd sources under -DWIN32. */
DIR *winfim_opendir(const char *path);
struct dirent *winfim_readdir(DIR *dp);
int winfim_closedir(DIR *dp);
int winfim_stat(const char *path, struct stat *st);
int winfim_open(const char *path, int flags, ...);
FILE *winfim_fopen(const char *path, const char *mode);

#ifdef WINFIM_STANDIN_INTERCEPT
#define opendir(p) winfim_opendir(p)
#define readdir(d) winfim_readdir(d)
#define closedir(d) winfim_closedir(d)
#define stat(p, s) winfim_stat((p), (s))
#define open(...) winfim_open(__VA_ARGS__)
#define fopen(p, m) winfim_fopen((p), (m))
#endif

#endif /* WINFIM_STANDIN_WINDOWS_H */
