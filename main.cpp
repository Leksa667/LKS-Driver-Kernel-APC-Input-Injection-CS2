// By Leksa667 2026

#include <ntddk.h>
#include <ntimage.h>
#include "xor_string.hpp"

struct LKS_APC_STATE {
    ULONG_PTR Reserved[6];
};

struct LKS_PEB {
    UCHAR Reserved1[0x020];
    PVOID ProcessParameters;
};

struct LKS_PARAMS {
    UCHAR Reserved[0x208];
    PVOID Reserved2[5];
};

#define SystemProcessInformation 5
#define SystemModuleInformation  11

typedef struct _LKS_SYSTEM_PROCESS_INFORMATION {
    ULONG NextEntryOffset;
    ULONG NumberOfThreads;
    LARGE_INTEGER WorkingSetPrivateSize;
    ULONG HardFaultCount;
    ULONG NumberOfThreadsHighWatermark;
    ULONGLONG CycleTime;
    LARGE_INTEGER CreateTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER KernelTime;
    UNICODE_STRING ImageName;
    KPRIORITY BasePriority;
    HANDLE UniqueProcessId;
    HANDLE InheritedFromUniqueProcessId;
    ULONG HandleCount;
    ULONG SessionId;
    ULONG_PTR PageDirectoryBase;
    SIZE_T PeakVirtualSize;
    SIZE_T VirtualSize;
    ULONG PageFaultCount;
    SIZE_T PeakWorkingSetSize;
    SIZE_T WorkingSetSize;
    SIZE_T QuotaPeakPagedPoolUsage;
    SIZE_T QuotaPagedPoolUsage;
    SIZE_T QuotaPeakNonPagedPoolUsage;
    SIZE_T QuotaNonPagedPoolUsage;
    SIZE_T PagefileUsage;
    SIZE_T PeakPagefileUsage;
    SIZE_T PrivatePageCount;
    LARGE_INTEGER ReadOperationCount;
    LARGE_INTEGER WriteOperationCount;
    LARGE_INTEGER OtherOperationCount;
    LARGE_INTEGER ReadTransferCount;
    LARGE_INTEGER WriteTransferCount;
    LARGE_INTEGER OtherTransferCount;
} LKS_SYSTEM_PROCESS_INFORMATION, *LKS_PSYSTEM_PROCESS_INFORMATION;

typedef enum _KAPC_ENVIRONMENT {
    OriginalApcEnvironment,
    AttachedApcEnvironment,
    CurrentApcEnvironment,
    InsertApcEnvironment
} KAPC_ENVIRONMENT;

typedef VOID (*PKNORMAL_ROUTINE)(
    PVOID NormalContext,
    PVOID SystemArgument1,
    PVOID SystemArgument2
);

typedef VOID (*PKKERNEL_ROUTINE)(
    struct _KAPC *Apc,
    PKNORMAL_ROUTINE *NormalRoutine,
    PVOID *NormalContext,
    PVOID *SystemArgument1,
    PVOID *SystemArgument2
);

typedef VOID (*PKRUNDOWN_ROUTINE)(
    struct _KAPC *Apc
);

extern "C" {
    NTKERNELAPI VOID KeStackAttachProcess(PRKPROCESS Process, struct LKS_APC_STATE *ApcState);
    NTKERNELAPI VOID KeUnstackDetachProcess(struct LKS_APC_STATE *ApcState);
    NTKERNELAPI PCSTR PsGetProcessImageFileName(PEPROCESS Process);
    NTKERNELAPI PPEB PsGetProcessPeb(PEPROCESS Process);
    NTKERNELAPI NTSTATUS PsLookupProcessByProcessId(HANDLE ProcessId, PEPROCESS *Process);
    NTKERNELAPI NTSTATUS PsGetProcessExitStatus(PEPROCESS Process);
    NTSTATUS ZwQuerySystemInformation(ULONG SystemInformationClass, PVOID SystemInformation, ULONG SystemInformationLength, PULONG ReturnLength);
    NTKERNELAPI VOID KeInitializeApc(
        struct _KAPC *Apc,
        struct _KTHREAD *Thread,
        KAPC_ENVIRONMENT Environment,
        PKKERNEL_ROUTINE KernelRoutine,
        PKRUNDOWN_ROUTINE RundownRoutine,
        PKNORMAL_ROUTINE NormalRoutine,
        KPROCESSOR_MODE ApcMode,
        PVOID NormalContext
    );
    NTKERNELAPI BOOLEAN KeInsertQueueApc(
        struct _KAPC *Apc,
        PVOID SystemArgument1,
        PVOID SystemArgument2,
        KPRIORITY Increment
    );
    NTKERNELAPI NTSTATUS PsLookupThreadByThreadId(
        HANDLE ThreadId,
        PETHREAD *Thread
    );
}

#define SHARED_MEMORY_SIZE   0x1000
#define SHARED_SIGNATURE     0x4C4B535F
#define TARGET_PROCESS       EW(L"cs2.exe")
#define MAX_OFFSET_ENTRIES   2048
#define MAX_OFFSET_NAME      64
#define MSG_TYPE_OFFSET      0x01
#define MSG_TYPE_TEXT        0x02
#define MSG_TYPE_MOUSE_MOVE   0x04
#define MSG_TYPE_TARGET_THREAD 0x05

typedef struct _SYSTEM_MODULE_ENTRY {
    HANDLE Section;
    PVOID MappedBase;
    PVOID ImageBase;
    ULONG ImageSize;
    ULONG Flags;
    USHORT LoadOrderIndex;
    USHORT InitOrderIndex;
    USHORT LoadCount;
    USHORT OffsetToFileName;
    UCHAR FullPathName[256];
} SYSTEM_MODULE_ENTRY, *PSYSTEM_MODULE_ENTRY;

typedef struct _SYSTEM_MODULE_INFORMATION {
    ULONG ModulesCount;
    SYSTEM_MODULE_ENTRY Modules[1];
} SYSTEM_MODULE_INFORMATION, *PSYSTEM_MODULE_INFORMATION;

typedef struct _SYSTEM_THREAD_INFORMATION {
    LARGE_INTEGER KernelTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER CreateTime;
    ULONG WaitTime;
    PVOID StartAddress;
    CLIENT_ID ClientId;
    KPRIORITY Priority;
    LONG BasePriority;
    ULONG ContextSwitches;
    ULONG ThreadState;
    KWAIT_REASON WaitReason;
} SYSTEM_THREAD_INFORMATION, *PSYSTEM_THREAD_INFORMATION;

typedef struct _SHARED_MEMORY {
    ULONG          Signature;
    volatile LONG  WriteIndex;
    volatile LONG  ReadIndex;
    UCHAR          Data[SHARED_MEMORY_SIZE - 12];
} SHARED_MEMORY, *PSHARED_MEMORY;

typedef struct {
    CHAR  Module[MAX_OFFSET_NAME];
    CHAR  Name[MAX_OFFSET_NAME];
    ULONG Value;
} OFFSET_ENTRY;

BOOLEAN SharedMemoryWrite(PSHARED_MEMORY shm, const UCHAR* buffer, ULONG length)
{
    if (!shm || !buffer || length == 0) return FALSE;

    ULONG maxData = SHARED_MEMORY_SIZE - 12;
    LONG head = shm->WriteIndex;
    LONG tail = shm->ReadIndex;

    LONG occupied = head - tail;
    if (occupied < 0) occupied = 0;

    LONG freeSpace = (LONG)maxData - occupied;
    if (freeSpace < (LONG)length) return FALSE;

    for (ULONG i = 0; i < length; i++)
    {
        LONG targetOffset = (head + i) % maxData;
        shm->Data[targetOffset] = buffer[i];
    }

    KeMemoryBarrier();
    InterlockedExchangeAdd(&shm->WriteIndex, (LONG)length);
    return TRUE;
}

ULONG SharedMemoryRead(PSHARED_MEMORY shm, UCHAR* buffer, ULONG maxLength)
{
    if (!shm || !buffer || maxLength == 0) return 0;

    ULONG maxData = SHARED_MEMORY_SIZE - 12;
    LONG head = shm->WriteIndex;
    LONG tail = shm->ReadIndex;

    LONG occupied = head - tail;
    if (occupied <= 0) return 0;

    ULONG readLength = (ULONG)occupied;
    if (readLength > maxLength) readLength = maxLength;

    for (ULONG i = 0; i < readLength; i++)
    {
        LONG sourceOffset = (tail + i) % maxData;
        buffer[i] = shm->Data[sourceOffset];
    }

    KeMemoryBarrier();
    InterlockedExchangeAdd(&shm->ReadIndex, (LONG)readLength);
    return readLength;
}

static PVOID g_NtUserSendInput = NULL;

static PVOID FindModuleImageBase(PCWSTR moduleName)
{
    ULONG size = 0;
    NTSTATUS status = ZwQuerySystemInformation(SystemModuleInformation, &size, 0, &size);
    if (status != STATUS_INFO_LENGTH_MISMATCH) return NULL;

    PSYSTEM_MODULE_INFORMATION modInfo = (PSYSTEM_MODULE_INFORMATION)
        ExAllocatePoolWithTag(NonPagedPoolNx, size, 'ksL');
    if (!modInfo) return NULL;

    status = ZwQuerySystemInformation(SystemModuleInformation, modInfo, size, &size);
    if (!NT_SUCCESS(status))
    {
        ExFreePool(modInfo);
        return NULL;
    }

    PVOID base = NULL;
    for (ULONG i = 0; i < modInfo->ModulesCount; i++)
    {
        PCHAR name = (PCHAR)modInfo->Modules[i].FullPathName
                     + modInfo->Modules[i].OffsetToFileName;
        SIZE_T nameLen = strlen(name);
        SIZE_T targetLen = wcslen(moduleName);
        if (nameLen != targetLen) continue;

        BOOLEAN match = TRUE;
        for (SIZE_T j = 0; j < nameLen; j++)
        {
            if (RtlUpperChar(name[j]) != RtlUpperChar((CHAR)moduleName[j]))
            { match = FALSE; break; }
        }
        if (match)
        {
            base = modInfo->Modules[i].ImageBase;
            break;
        }
    }

    ExFreePool(modInfo);
    return base;
}

static PVOID FindWin32kExport(PCSTR exportName)
{
    PVOID bases[] = {
        FindModuleImageBase(L"win32kfull.sys"),
        FindModuleImageBase(L"win32kbase.sys"),
        FindModuleImageBase(L"win32k.sys"),
    };

    for (int i = 0; i < 3; i++)
    {
        PVOID base = bases[i];
        if (!base) continue;

        __try
        {
            PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)base;
            if (dos->e_magic != IMAGE_DOS_SIGNATURE) continue;

            PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)((PUCHAR)base + dos->e_lfanew);
            if (nt->Signature != IMAGE_NT_SIGNATURE) continue;

            IMAGE_DATA_DIRECTORY dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
            if (dir.Size == 0) continue;

            PIMAGE_EXPORT_DIRECTORY exports = (PIMAGE_EXPORT_DIRECTORY)((PUCHAR)base + dir.VirtualAddress);
            PULONG names = (PULONG)((PUCHAR)base + exports->AddressOfNames);
            PULONG funcs = (PULONG)((PUCHAR)base + exports->AddressOfFunctions);
            PUSHORT ordinals = (PUSHORT)((PUCHAR)base + exports->AddressOfNameOrdinals);

            for (ULONG j = 0; j < exports->NumberOfNames; j++)
            {
                PCHAR name = (PCHAR)((PUCHAR)base + names[j]);
                if (strcmp(name, exportName) == 0)
                {
                    return (PVOID)((PUCHAR)base + funcs[ordinals[j]]);
                }
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            continue;
        }
    }
    return NULL;
}

static PVOID GetNtUserSendInput()
{
    if (!g_NtUserSendInput)
    {
        g_NtUserSendInput = FindWin32kExport("NtUserSendInput");
        DbgPrint("[LksDriver] FindWin32kExport('NtUserSendInput') -> 0x%llX\n",
            (ULONG_PTR)g_NtUserSendInput);
    }
    return g_NtUserSendInput;
}

static PETHREAD g_TargetThread = NULL;
static PVOID g_KernelSharedMem   = NULL;
static PVOID g_UserSharedMem     = NULL;
static PMDL g_Mdl                = NULL;
static PEPROCESS g_TargetProcess = NULL;
static HANDLE g_PollThread       = NULL;
static volatile BOOLEAN g_Running = FALSE;

static OFFSET_ENTRY g_OffsetTable[MAX_OFFSET_ENTRIES];
static volatile LONG g_OffsetCount = 0;

ULONG FindOffset(PCSTR module, PCSTR name)
{
    UNREFERENCED_PARAMETER(module);
    for (LONG i = 0; i < g_OffsetCount; i++)
    {
        if (_stricmp(g_OffsetTable[i].Name, name) == 0)
            return g_OffsetTable[i].Value;
    }
    return 0;
}

static VOID StoreOffset(const CHAR* module, UCHAR modLen, const CHAR* name, UCHAR nameLen, ULONG value)
{
    if (modLen >= MAX_OFFSET_NAME) modLen = MAX_OFFSET_NAME - 1;
    if (nameLen >= MAX_OFFSET_NAME) nameLen = MAX_OFFSET_NAME - 1;

    LONG idx = InterlockedExchangeAdd(&g_OffsetCount, 1);
    if (idx >= MAX_OFFSET_ENTRIES)
    {
        InterlockedExchangeAdd(&g_OffsetCount, -1);
        return;
    }

    RtlCopyMemory(g_OffsetTable[idx].Module, module, modLen);
    g_OffsetTable[idx].Module[modLen] = '\0';
    RtlCopyMemory(g_OffsetTable[idx].Name, name, nameLen);
    g_OffsetTable[idx].Name[nameLen] = '\0';
    g_OffsetTable[idx].Value = value;
}

typedef struct _MOVE_APC_DATA {
    int dx;
    int dy;
    PVOID NtUserSendInputAddr;
} MOVE_APC_DATA, *PMOVE_APC_DATA;

static VOID MouseMoveApcRoutine(
    struct _KAPC *Apc,
    PKNORMAL_ROUTINE *NormalRoutine,
    PVOID *NormalContext,
    PVOID *SystemArgument1,
    PVOID *SystemArgument2
)
{
    UNREFERENCED_PARAMETER(NormalRoutine);
    UNREFERENCED_PARAMETER(NormalContext);
    UNREFERENCED_PARAMETER(SystemArgument1);
    UNREFERENCED_PARAMETER(SystemArgument2);

    PMOVE_APC_DATA data = (PMOVE_APC_DATA)(Apc + 1);
    if (!data->NtUserSendInputAddr) return;

    struct {
        ULONG type;
        LONG dx;
        LONG dy;
        ULONG mouseData;
        ULONG dwFlags;
        ULONG time;
        ULONG_PTR dwExtraInfo;
    } input = {};

    input.type = 0;
    input.dx = data->dx;
    input.dy = data->dy;
    input.dwFlags = 0x0001;

    typedef NTSTATUS (*NtUserSendInputFn)(ULONG, PVOID, ULONG);
    ((NtUserSendInputFn)data->NtUserSendInputAddr)(1, &input, sizeof(input));
}

static VOID MouseMoveRundownRoutine(struct _KAPC *Apc)
{
    ExFreePoolWithTag(Apc, 'ksL');
}

static BOOLEAN QueueMouseMoveApc(int dx, int dy)
{
    PVOID ntUserSendInput = GetNtUserSendInput();
    if (!ntUserSendInput || !g_TargetThread) return FALSE;

    if (PsGetProcessExitStatus(g_TargetProcess) != STATUS_PENDING) return FALSE;

    struct _KAPC *apc = (struct _KAPC *)ExAllocatePoolWithTag(
        NonPagedPoolNx, sizeof(struct _KAPC) + sizeof(MOVE_APC_DATA), 'ksL');
    if (!apc) return FALSE;

    PMOVE_APC_DATA data = (PMOVE_APC_DATA)(apc + 1);
    data->dx = dx;
    data->dy = dy;
    data->NtUserSendInputAddr = ntUserSendInput;

    KeInitializeApc(
        apc,
        (struct _KTHREAD *)g_TargetThread,
        OriginalApcEnvironment,
        MouseMoveApcRoutine,
        MouseMoveRundownRoutine,
        NULL,
        KernelMode,
        NULL
    );

    BOOLEAN queued = KeInsertQueueApc(apc, NULL, NULL, 2);
    if (!queued)
    {
        ExFreePoolWithTag(apc, 'ksL');
    }
    return queued;
}

static VOID ProcessMessage(const UCHAR* data, ULONG length)
{
    if (length < 1) return;

    switch (data[0])
    {
    case MSG_TYPE_OFFSET:
        if (length >= 7)
        {
            UCHAR modLen = data[1];
            if (1 + 1 + modLen + 1 + 4 <= length)
            {
                UCHAR nameLen = data[2 + modLen];
                if (1 + 1 + modLen + 1 + nameLen + 4 <= length)
                {
                    const CHAR* module = (const CHAR*)(data + 2);
                    const CHAR* name = (const CHAR*)(data + 2 + modLen + 1);
                    ULONG value = *(const ULONG*)(data + 2 + modLen + 1 + nameLen);
                    StoreOffset(module, modLen, name, nameLen, value);
                }
            }
        }
        break;
    case MSG_TYPE_TARGET_THREAD:
        if (length >= 9)
        {
            HANDLE tid = *(HANDLE*)(data + 1);
            if (g_TargetThread)
            {
                ObDereferenceObject(g_TargetThread);
                g_TargetThread = NULL;
            }
            NTSTATUS st = PsLookupThreadByThreadId(tid, &g_TargetThread);
            if (NT_SUCCESS(st) && g_TargetThread)
            {
                ObReferenceObject(g_TargetThread);
                DbgPrint("[LksDriver] TargetThread set: TID=%u thread=0x%llX\n", (ULONG)(ULONG_PTR)tid, (ULONG_PTR)g_TargetThread);
            }
            else
            {
                g_TargetThread = NULL;
                DbgPrint("[LksDriver] PsLookupThreadByThreadId(%u) failed: 0x%X\n", (ULONG)(ULONG_PTR)tid, st);
            }
        }
        break;
    case MSG_TYPE_MOUSE_MOVE:
        if (length >= 9)
        {
            int dx = *(int*)(data + 1);
            int dy = *(int*)(data + 5);
            BOOLEAN queued = QueueMouseMoveApc(dx, dy);
            DbgPrint("[LksDriver] MouseMove(dx=%d dy=%d) QueueApc=%d\n", dx, dy, queued);
        }
        break;
    }
}

NTSTATUS FindProcessByName(PCWSTR name, PEPROCESS* process)
{
    NTSTATUS status;
    ULONG bufferSize = 0x10000;
    LKS_PSYSTEM_PROCESS_INFORMATION buffer = NULL;

    do
    {
        if (buffer) ExFreePool(buffer);
        buffer = (LKS_PSYSTEM_PROCESS_INFORMATION)
            ExAllocatePoolWithTag(NonPagedPoolNx, bufferSize, 'ksL');
        if (!buffer)
            return STATUS_INSUFFICIENT_RESOURCES;

        ULONG returnLength = 0;
        status = ZwQuerySystemInformation(
            SystemProcessInformation, buffer, bufferSize, &returnLength
        );

        if (status == STATUS_INFO_LENGTH_MISMATCH)
        {
            bufferSize *= 2;
            if (bufferSize > 0x200000)
            {
                ExFreePool(buffer);
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            continue;
        }

        break;
    } while (TRUE);

    if (!NT_SUCCESS(status))
    {
        ExFreePool(buffer);
        return status;
    }

    UNICODE_STRING targetName;
    RtlInitUnicodeString(&targetName, name);

    LKS_PSYSTEM_PROCESS_INFORMATION current = buffer;
    status = STATUS_NOT_FOUND;

    while (TRUE)
    {
        if (current->ImageName.Buffer && current->UniqueProcessId)
        {
            if (RtlCompareUnicodeString(&current->ImageName, &targetName, TRUE) == 0)
            {
                status = PsLookupProcessByProcessId(current->UniqueProcessId, process);
                if (NT_SUCCESS(status)) break;
            }

            if (current->ImageName.Length > targetName.Length + sizeof(WCHAR))
            {
                UNICODE_STRING suffix;
                suffix.Length = targetName.Length;
                suffix.MaximumLength = targetName.Length;
                USHORT offset = (current->ImageName.Length - targetName.Length) / sizeof(WCHAR);
                suffix.Buffer = current->ImageName.Buffer + offset;

                if (suffix.Buffer[-1] == L'\\' || suffix.Buffer[-1] == L'/')
                {
                    if (RtlCompareUnicodeString(&suffix, &targetName, TRUE) == 0)
                    {
                        status = PsLookupProcessByProcessId(current->UniqueProcessId, process);
                        if (NT_SUCCESS(status)) break;
                    }
                }
            }
        }

        if (current->NextEntryOffset == 0) break;
        current = (LKS_PSYSTEM_PROCESS_INFORMATION)
            ((PUCHAR)current + current->NextEntryOffset);
    }

    ExFreePool(buffer);
    return status;
}

NTSTATUS SetupSharedMemory(PEPROCESS target)
{
    if (PsGetProcessExitStatus(target) != STATUS_PENDING)
        return STATUS_PROCESS_IS_TERMINATING;

    PHYSICAL_ADDRESS lowAddr  = { 0 };
    PHYSICAL_ADDRESS highAddr = { 0xFFFFFFFFFFFFFFFFull };
    PHYSICAL_ADDRESS skipAddr = { 0 };

    PVOID kernelVa = MmAllocateContiguousMemorySpecifyCacheNode(
        SHARED_MEMORY_SIZE, lowAddr, highAddr, skipAddr, MmCached, 0
    );

    if (!kernelVa)
        return STATUS_INSUFFICIENT_RESOURCES;

    RtlZeroMemory(kernelVa, SHARED_MEMORY_SIZE);
    ((PSHARED_MEMORY)kernelVa)->Signature = SHARED_SIGNATURE;

    PMDL mdl = IoAllocateMdl(kernelVa, SHARED_MEMORY_SIZE, FALSE, FALSE, NULL);
    if (!mdl)
    {
        MmFreeContiguousMemory(kernelVa);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    MmBuildMdlForNonPagedPool(mdl);

    if (PsGetProcessExitStatus(target) != STATUS_PENDING)
    {
        IoFreeMdl(mdl);
        MmFreeContiguousMemory(kernelVa);
        return STATUS_PROCESS_IS_TERMINATING;
    }

    struct LKS_APC_STATE apc;
    KeStackAttachProcess((PKPROCESS)target, &apc);

    PVOID userVa = NULL;
    NTSTATUS status = STATUS_SUCCESS;

    __try
    {
        userVa = MmMapLockedPagesSpecifyCache(
            mdl, UserMode, MmCached, NULL, FALSE, NormalPagePriority
        );
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        status = GetExceptionCode();
        userVa = NULL;
    }

    if (userVa && NT_SUCCESS(status))
    {
        __try
        {
            struct LKS_PEB *peb = (struct LKS_PEB *)PsGetProcessPeb(target);
            if (peb)
            {
                PVOID processParams = NULL;
                __try
                {
                    ProbeForRead(peb, sizeof(struct LKS_PEB), sizeof(ULONG_PTR));
                    processParams = peb->ProcessParameters;
                }
                __except (EXCEPTION_EXECUTE_HANDLER)
                {
                    processParams = NULL;
                }

                if (processParams)
                {
                    struct LKS_PARAMS *params = (struct LKS_PARAMS *)processParams;
                    ProbeForWrite(params, sizeof(struct LKS_PARAMS), sizeof(ULONG_PTR));
                    params->Reserved2[0] = userVa;
                }
                else
                {
                    status = STATUS_INVALID_PARAMETER;
                }
            }
            else
            {
                status = STATUS_INVALID_PARAMETER;
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            status = GetExceptionCode();
        }

        if (!NT_SUCCESS(status))
        {
            __try
            {
                MmUnmapLockedPages(userVa, mdl);
            }
            __except (EXCEPTION_EXECUTE_HANDLER) {}
            userVa = NULL;
        }
        else
        {
            g_UserSharedMem = userVa;
        }
    }

    KeUnstackDetachProcess(&apc);

    if (!userVa || !NT_SUCCESS(status))
    {
        IoFreeMdl(mdl);
        MmFreeContiguousMemory(kernelVa);
        return (status != STATUS_SUCCESS) ? status : STATUS_UNSUCCESSFUL;
    }

    g_KernelSharedMem = kernelVa;
    g_Mdl             = mdl;
    return STATUS_SUCCESS;
}

VOID CustomDriverUnload(
    _In_ PDRIVER_OBJECT DriverObject
)
{
    UNREFERENCED_PARAMETER(DriverObject);

    g_Running = FALSE;

    if (g_TargetThread)
    {
        ObDereferenceObject(g_TargetThread);
        g_TargetThread = NULL;
    }

    if (g_PollThread)
    {
        LARGE_INTEGER delay;
        delay.QuadPart = -(200 * 10000);
        KeDelayExecutionThread(KernelMode, FALSE, &delay);
        ZwClose(g_PollThread);
        g_PollThread = NULL;
    }

    if (g_UserSharedMem && g_TargetProcess && g_Mdl)
    {
        if (PsGetProcessExitStatus(g_TargetProcess) == STATUS_PENDING)
        {
            struct LKS_APC_STATE apc;
            __try
            {
                KeStackAttachProcess((PKPROCESS)g_TargetProcess, &apc);
                MmUnmapLockedPages(g_UserSharedMem, g_Mdl);
                KeUnstackDetachProcess(&apc);
            }
            __except (EXCEPTION_EXECUTE_HANDLER) {}
        }
    }

    if (g_Mdl)
    {
        IoFreeMdl(g_Mdl);
        g_Mdl = NULL;
    }

    if (g_KernelSharedMem)
    {
        MmFreeContiguousMemory(g_KernelSharedMem);
        g_KernelSharedMem = NULL;
    }

    if (g_TargetProcess)
    {
        ObDereferenceObject(g_TargetProcess);
        g_TargetProcess = NULL;
    }
}

VOID PollingThread(PVOID Context)
{
    UNREFERENCED_PARAMETER(Context);
    PSHARED_MEMORY shm = (PSHARED_MEMORY)g_KernelSharedMem;
    UCHAR buffer[256];

    while (g_Running)
    {
        ULONG read = SharedMemoryRead(shm, buffer, sizeof(buffer));
        if (read > 0)
        {
            ProcessMessage(buffer, read);
        }

        LARGE_INTEGER delay;
        delay.QuadPart = -(50 * 10000);
        KeDelayExecutionThread(KernelMode, FALSE, &delay);
    }

    PsTerminateSystemThread(STATUS_SUCCESS);
}

NTSTATUS CustomDriverEntry(
    _In_ PDRIVER_OBJECT  DriverObject,
    _In_ PUNICODE_STRING RegistryPath
)
{
    UNREFERENCED_PARAMETER(RegistryPath);

    if (DriverObject != NULL)
    {
        DriverObject->DriverUnload = CustomDriverUnload;
    }

    PEPROCESS targetProcess = NULL;
    NTSTATUS status = FindProcessByName(TARGET_PROCESS, &targetProcess);
    if (!NT_SUCCESS(status))
    {
        DbgPrint("LksDriver: cs2.exe not found (0x%X)\n", status);
        return status;
    }
    DbgPrint("LksDriver: cs2.exe found, PEPROCESS=0x%llX\n", (ULONG_PTR)targetProcess);

    g_TargetProcess = targetProcess;
    ObReferenceObject(g_TargetProcess);

    status = SetupSharedMemory(targetProcess);
    if (!NT_SUCCESS(status))
    {
        DbgPrint("LksDriver: SetupSharedMemory failed: 0x%X\n", status);
        ObDereferenceObject(g_TargetProcess);
        g_TargetProcess = NULL;
        return status;
    }
    DbgPrint("LksDriver: shared memory OK (kv=0x%llX uv=0x%llX)\n",
        (ULONG_PTR)g_KernelSharedMem, (ULONG_PTR)g_UserSharedMem);

    GetNtUserSendInput();

    HANDLE threadHandle = NULL;
    status = PsCreateSystemThread(&threadHandle, THREAD_ALL_ACCESS, NULL, NULL, NULL, PollingThread, NULL);
    if (NT_SUCCESS(status))
    {
        ZwClose(threadHandle);
        g_Running = TRUE;
        DbgPrint("LksDriver: polling thread created, driver ready\n");
    }
    else
    {
        DbgPrint("LksDriver: PsCreateSystemThread failed: 0x%X\n", status);
        ObDereferenceObject(g_TargetProcess);
        g_TargetProcess = NULL;
        return status;
    }

    return STATUS_SUCCESS;
}
