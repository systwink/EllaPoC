#pragma once

/* ================================================================== */
/*  ellashared.h — shared between kernel driver and user-mode client  */
/*                                                                    */
/*  Include AFTER <ntifs.h> (driver) or <windows.h> (client).         */
/* ================================================================== */

#ifndef BYTE
typedef unsigned char BYTE;
#endif
#ifndef BOOLEAN
typedef unsigned char BOOLEAN;
#endif

/* ---- IOCTL codes — each function number MUST be unique ---- */
/* ---- IOCTL codes — each function number MUST be unique ---- */

// Core / Process
#define IOCTL_HIDE_DRIVER           CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_SET_PROTECTION        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_GET_PROTECTION        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_SET_PROTECTED_PID     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_HIDE_PROCESS          CTL_CODE(FILE_DEVICE_UNKNOWN, 0x805, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_UNHIDE_PROCESS        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x806, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_ELEVATE_PROCESS       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x807, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_DELEVATE_PROCESS      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x808, METHOD_BUFFERED, FILE_ANY_ACCESS)

// PTE / Memory / Hardware
#define IOCTL_CR4_TOGGLE            CTL_CODE(FILE_DEVICE_UNKNOWN, 0x809, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_PHYS_READ             CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80A, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_PHYS_WRITE            CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80B, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_PTE_AUTO_MODE         CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80C, METHOD_BUFFERED, FILE_ANY_ACCESS) // NO trailing comma

#define IOCTL_PTE_READ              CTL_CODE(FILE_DEVICE_UNKNOWN, 0x810, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_PTE_WRITE             CTL_CODE(FILE_DEVICE_UNKNOWN, 0x811, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_GET_MODULE_BY_ADDR    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x812, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_GET_VAD_MAP           CTL_CODE(FILE_DEVICE_UNKNOWN, 0x813, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define IOCTL_MEM_READ              CTL_CODE(FILE_DEVICE_UNKNOWN, 0x820, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_MEM_WRITE             CTL_CODE(FILE_DEVICE_UNKNOWN, 0x821, METHOD_BUFFERED, FILE_ANY_ACCESS)

// Boot / Logs / Config
#define IOCTL_SET_BOOT_CONFIG       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x824, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_GET_BOOT_CONFIG       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x825, METHOD_BUFFERED, FILE_ANY_ACCESS) // Fixed: was 0x821
#define IOCTL_RESET_BOOT_CONFIG     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x826, METHOD_BUFFERED, FILE_ANY_ACCESS) // Fixed: was 0x822
#define IOCTL_APPLY_BOOT_CONFIG     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x827, METHOD_BUFFERED, FILE_ANY_ACCESS) // Fixed: was 0x823

// Injection / Kernel exec
#define IOCTL_INJECT_KERNEL         CTL_CODE(FILE_DEVICE_UNKNOWN, 0x830, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_INJECT_SHELLCODE      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x831, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_KERNEL_EXEC           CTL_CODE(FILE_DEVICE_UNKNOWN, 0x832, METHOD_BUFFERED, FILE_ANY_ACCESS)

// Process Controls
#define IOCTL_SUSPEND_KERNEL        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x840, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_RESUME_KERNEL         CTL_CODE(FILE_DEVICE_UNKNOWN, 0x841, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_KILL_KERNEL           CTL_CODE(FILE_DEVICE_UNKNOWN, 0x842, METHOD_BUFFERED, FILE_ANY_ACCESS)

// Protections / Deny List
#define IOCTL_DISABLE_PROTECTION    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x850, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_SET_PROCESS_MASK      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x851, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_SET_LOG_ENABLED       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x852, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_CLEAR_LOG             CTL_CODE(FILE_DEVICE_UNKNOWN, 0x854, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_DELETE_LOG            CTL_CODE(FILE_DEVICE_UNKNOWN, 0x855, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_LOG_STATUS            CTL_CODE(FILE_DEVICE_UNKNOWN, 0x856, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_CLEAN_ELLA_SERVICE    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x860, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_CLEAR_DENY            CTL_CODE(FILE_DEVICE_UNKNOWN, 0x861, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_SET_DENY_PATH         CTL_CODE(FILE_DEVICE_UNKNOWN, 0x862, METHOD_BUFFERED, FILE_ANY_ACCESS)

// Driver / Tools
#define IOCTL_SOFT_DISABLE          CTL_CODE(FILE_DEVICE_UNKNOWN, 0x870, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_SOFT_ENABLE           CTL_CODE(FILE_DEVICE_UNKNOWN, 0x871, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_DRIVER_STATUS         CTL_CODE(FILE_DEVICE_UNKNOWN, 0x872, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_DRV_LIST              CTL_CODE(FILE_DEVICE_UNKNOWN, 0x900, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_DRV_LOAD              CTL_CODE(FILE_DEVICE_UNKNOWN, 0x901, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_DRV_UNLOAD            CTL_CODE(FILE_DEVICE_UNKNOWN, 0x902, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_DRV_NEUTER            CTL_CODE(FILE_DEVICE_UNKNOWN, 0x903, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define IOCTL_PROC_LIST             CTL_CODE(FILE_DEVICE_UNKNOWN, 0x930, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_DUMP_REGIONS          CTL_CODE(FILE_DEVICE_UNKNOWN, 0x931, METHOD_BUFFERED, FILE_ANY_ACCESS) // Fixed: was 0x812
#define IOCTL_GET_PROCESS_FLAGS     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x932, METHOD_BUFFERED, FILE_ANY_ACCESS) // Fixed: was 0x813
#define IOCTL_GET_HYPERVISOR_STATUS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x933, METHOD_BUFFERED, FILE_ANY_ACCESS) // Fixed: was 0x820

/* ---- PTE edit flags ---- */
#define PTE_EDIT_PRESENT     0x00000001u
#define PTE_EDIT_WRITE       0x00000002u
#define PTE_EDIT_USER        0x00000004u
#define PTE_EDIT_NX          0x00000008u
#define PTE_EDIT_CLEAR       0x80000000u

/* ---- PTE request / response ---- */
typedef struct _PTE_REQ {
    HANDLE      Pid;
    WCHAR       ProcessName[64];
    ULONG_PTR   VirtualAddress;
    UINT64      NewPteValue;
    UINT32      Flags;
    UINT32      _pad;
} PTE_REQ;

typedef struct _PTE_RES {
    ULONG_PTR   VirtualAddress;
    UINT64      PhysicalAddress;
    UINT64      PteAddress;
    UINT64      PteValue;
    NTSTATUS    Status;
    BOOLEAN     Success;
    BOOLEAN     IsLargePage;
    BYTE        _pad[2];
} PTE_RES;

/* ---- Module lookup ---- */
typedef struct _MOD_REQ {
    HANDLE      Pid;
    WCHAR       ProcessName[64];
    ULONG_PTR   Address;
} MOD_REQ;

typedef struct _MOD_RES {
    BOOLEAN     Found;
    BYTE        _pad[7];
    ULONG_PTR   ModuleBase;
    ULONG_PTR   ModuleSize;
    WCHAR       ModuleName[260];
    NTSTATUS    Status;
} MOD_RES;

/* ---- VAD map ---- */
typedef struct _VAD_ENTRY {
    ULONG_PTR   BaseAddress;
    ULONG_PTR   Size;
    ULONG       Protection;
    BOOLEAN     Present;
    BOOLEAN     User;
    BOOLEAN     Writable;
    BOOLEAN     Executable;
    UINT32      _pad;
} VAD_ENTRY;

typedef struct _VAD_MAP_RES {
    ULONG       Count;
    ULONG       _pad;
    VAD_ENTRY   Entries[1];
} VAD_MAP_RES, * PVAD_MAP_RES;

typedef struct _HIDE_DRV_REQ {
    WCHAR   DriverName[128];
    BOOLEAN ForceUnsafe;
    BYTE    _pad[3];
} HIDE_DRV_REQ;

/* ---- CR4 toggle ---- */
typedef struct _CR4_REQ {
    UINT64 BitsToSet;
    UINT64 BitsToClear;
} CR4_REQ;

/* ---- Physical R/W ---- */
#define PHYS_MAX_XFER 0x1000
typedef struct _PHYS_REQ {
    UINT64 PhysicalAddress;
    UINT32 Size;
    UINT32 _Pad;
} PHYS_REQ;

typedef struct _PHYS_RES {
    NTSTATUS Status;
    UINT32   BytesTransferred;
} PHYS_RES;

/* ---- Memory read/write ---- */
typedef struct _MEM_REQ {
    HANDLE    Pid;
    ULONG_PTR Address;
    ULONG     Size;
    ULONG     _Pad;
} MEM_REQ;
typedef MEM_REQ* PMEM_REQ;

typedef struct _AUTO_MODE_REQ {
    HANDLE    Pid;
    ULONG_PTR VirtualAddress;
    UINT64    WriteValue;      /* Value to write (optional) */
} AUTO_MODE_REQ;

typedef struct _AUTO_MODE_RES {
    NTSTATUS  Status;

    // Results of Step 1: WalkPTE
    ULONG_PTR PteAddress;
    UINT64    PteValue;
    UINT64    PhysicalAddress;
    BOOLEAN   IsLargePage;

    // Results of Step 2: Physical Write Test
    NTSTATUS  PhysWriteStatus;
    BOOLEAN   PhysWriteSuccess;

    // Results of Step 3: Virtual PTE Write Test
    NTSTATUS  VirtWriteStatus;
    BOOLEAN   VirtWriteSuccess;
} AUTO_MODE_RES;

/* ---- Status macros ---- */
#define STATUS_ELLA_LOCK_UNAVAILABLE  ((DWORD)0xE0000001L)
#define STATUS_ELLA_ALREADY_HIDDEN    ((DWORD)0xE0000002L)
#define STATUS_BUFFER_TOO_SMALL_D     ((DWORD)0xC0000023L)
#define STATUS_NONCONTINUABLE_D       ((DWORD)0xC0000025L)
#define STATUS_NOT_SUPPORTED_D        ((DWORD)0xC00000BBL)

#ifndef PROCESS_QUERY_INFORMATION
#define PROCESS_QUERY_INFORMATION 0x0400
#endif