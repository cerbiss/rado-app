/*
 * Handle stripping for RADO's own processes. The service names them over the port
 * (by process id, resolved here to the object, so a recycled id protects nothing).
 * Handles asked for by SYSTEM, the kernel or another RADO process are left alone.
 */
#include "rado_fs.h"

#ifndef PROCESS_TERMINATE
#define PROCESS_TERMINATE 0x0001
#endif
#define RADO_PROCESS_CREATE_THREAD 0x0002
#define RADO_PROCESS_VM_OPERATION 0x0008
#define RADO_PROCESS_VM_READ 0x0010
#define RADO_PROCESS_VM_WRITE 0x0020
#define RADO_PROCESS_DUP_HANDLE 0x0040
#define RADO_PROCESS_SUSPEND_RESUME 0x0800
#define RADO_THREAD_TERMINATE 0x0001
#define RADO_THREAD_SUSPEND_RESUME 0x0002
#define RADO_THREAD_SET_CONTEXT 0x0010
#define RADO_THREAD_SET_TOKEN 0x0080

typedef struct RADO_PROTECTED {
    PEPROCESS Process; /* referenced */
    ULONG Level;
} RADO_PROTECTED;

static RADO_PROTECTED RadoList[RADO_MAX_PROTECTED_PROCESSES];
static EX_PUSH_LOCK RadoListLock;
static PVOID RadoHandle;

NTSTATUS RadoProtectAdd(_In_ HANDLE ProcessId, _In_ ULONG Level)
{
    PEPROCESS process = NULL;
    NTSTATUS status;
    ULONG i;

    if (Level != RADO_PROTECT_FULL && Level != RADO_PROTECT_UI) {
        return STATUS_INVALID_PARAMETER;
    }
    status = PsLookupProcessByProcessId(ProcessId, &process);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = STATUS_QUOTA_EXCEEDED;
    FltAcquirePushLockExclusive(&RadoListLock);
    for (i = 0; i < RADO_MAX_PROTECTED_PROCESSES; i++) {
        if (RadoList[i].Process == process) {
            RadoList[i].Level = Level;
            status = STATUS_SUCCESS;
            break;
        }
    }
    for (i = 0; i < RADO_MAX_PROTECTED_PROCESSES && status != STATUS_SUCCESS; i++) {
        if (RadoList[i].Process == NULL) {
            RadoList[i].Process = process;
            RadoList[i].Level = Level;
            process = NULL; /* the list keeps the reference */
            status = STATUS_SUCCESS;
        }
    }
    FltReleasePushLock(&RadoListLock);
    if (process != NULL) {
        ObDereferenceObject(process);
    }
    return status;
}

static void RadoProtectDrop(_In_opt_ PEPROCESS Process)
{
    ULONG i;

    FltAcquirePushLockExclusive(&RadoListLock);
    for (i = 0; i < RADO_MAX_PROTECTED_PROCESSES; i++) {
        if (RadoList[i].Process != NULL && (Process == NULL || RadoList[i].Process == Process)) {
            ObDereferenceObject(RadoList[i].Process);
            RadoList[i].Process = NULL;
            RadoList[i].Level = 0;
        }
    }
    FltReleasePushLock(&RadoListLock);
}

void RadoProtectClear(void)
{
    RadoProtectDrop(NULL);
}

void RadoProtectForget(_In_ PEPROCESS Process)
{
    RadoProtectDrop(Process);
}

static ULONG RadoLevel(_In_ PEPROCESS Process)
{
    ULONG level = 0;
    ULONG i;

    if (Process == Rado.Service) {
        return RADO_PROTECT_FULL;
    }
    FltAcquirePushLockShared(&RadoListLock);
    for (i = 0; i < RADO_MAX_PROTECTED_PROCESSES; i++) {
        if (RadoList[i].Process == Process) {
            level = RadoList[i].Level;
            break;
        }
    }
    FltReleasePushLock(&RadoListLock);
    return level;
}

static OB_PREOP_CALLBACK_STATUS RadoPreObject(_In_ PVOID Context,
                                              _Inout_ POB_PRE_OPERATION_INFORMATION Info)
{
    BOOLEAN thread;
    PEPROCESS target;
    PEPROCESS requester = PsGetCurrentProcess();
    ACCESS_MASK *desired;
    ACCESS_MASK strip;
    ULONG level;
    RADO_POLICY policy;

    UNREFERENCED_PARAMETER(Context);
    if (Info->KernelHandle || Rado.ClientPort == NULL) {
        return OB_PREOP_SUCCESS;
    }
    thread = Info->ObjectType == *PsThreadType;
    target = thread ? IoThreadToProcess((PETHREAD)Info->Object) : (PEPROCESS)Info->Object;
    if (requester == target) {
        return OB_PREOP_SUCCESS;
    }
    level = RadoLevel(target);
    if (level == 0 || RadoLevel(requester) != 0) {
        return OB_PREOP_SUCCESS;
    }
    RadoPolicyGet(&policy);
    if (!policy.SelfProtect || RadoCallerIsSystem()) {
        return OB_PREOP_SUCCESS;
    }

    desired = Info->Operation == OB_OPERATION_HANDLE_CREATE
                  ? &Info->Parameters->CreateHandleInformation.DesiredAccess
                  : &Info->Parameters->DuplicateHandleInformation.DesiredAccess;
    if (thread) {
        strip = RADO_THREAD_TERMINATE | RADO_THREAD_SUSPEND_RESUME | RADO_THREAD_SET_CONTEXT |
                RADO_THREAD_SET_TOKEN;
    } else {
        strip = PROCESS_TERMINATE | RADO_PROCESS_SUSPEND_RESUME | RADO_PROCESS_CREATE_THREAD |
                RADO_PROCESS_VM_OPERATION | RADO_PROCESS_VM_WRITE;
        /* The window's own web view needs to read and duplicate. */
        if (level == RADO_PROTECT_FULL) {
            strip |= RADO_PROCESS_VM_READ | RADO_PROCESS_DUP_HANDLE;
        }
    }
    if (FlagOn(*desired, strip)) {
        BOOLEAN hostile = !thread && FlagOn(*desired, PROCESS_TERMINATE | RADO_PROCESS_VM_WRITE) &&
                          Info->Operation == OB_OPERATION_HANDLE_CREATE;
        *desired &= ~strip;
        RADO_COUNT_STAT(HandlesStripped);
        if (hostile) {
            RADO_EVENT *event = RadoEventNew(RadoEventHandleStripped);
            if (event != NULL) {
                event->TargetProcessId = HandleToULong(PsGetProcessId(target));
                RadoNotify(event);
            }
        }
    }
    return OB_PREOP_SUCCESS;
}

NTSTATUS RadoProtectStart(void)
{
    static OB_OPERATION_REGISTRATION operations[2];
    OB_CALLBACK_REGISTRATION registration;

    FltInitializePushLock(&RadoListLock);
    operations[0].ObjectType = PsProcessType;
    operations[0].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    operations[0].PreOperation = RadoPreObject;
    operations[1].ObjectType = PsThreadType;
    operations[1].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    operations[1].PreOperation = RadoPreObject;

    RtlZeroMemory(&registration, sizeof(registration));
    registration.Version = OB_FLT_REGISTRATION_VERSION;
    registration.OperationRegistrationCount = 2;
    RtlInitUnicodeString(&registration.Altitude, RADO_ALTITUDE);
    registration.OperationRegistration = operations;
    return ObRegisterCallbacks(&registration, &RadoHandle);
}

void RadoProtectStop(void)
{
    if (RadoHandle != NULL) {
        ObUnRegisterCallbacks(RadoHandle);
        RadoHandle = NULL;
    }
    RadoProtectClear();
}
