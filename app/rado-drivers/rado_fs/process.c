/*
 * Process creation (can be refused), remote threads and kernel images (reported).
 * Image-load notifications cannot stop a driver: blocking one happens when its file is
 * opened for execution, in files.c.
 */
#include "rado_fs.h"

#define RADO_NEW_PROCESSES 128

/* Processes that have not had their first thread: their parent creates it. */
static HANDLE RadoNew[RADO_NEW_PROCESSES];
static ULONG RadoNewAt;
static KSPIN_LOCK RadoNewLock;

static void RadoNewAdd(_In_ HANDLE ProcessId)
{
    KIRQL irql;
    KeAcquireSpinLock(&RadoNewLock, &irql);
    RadoNew[RadoNewAt++ % RADO_NEW_PROCESSES] = ProcessId;
    KeReleaseSpinLock(&RadoNewLock, irql);
}

static BOOLEAN RadoNewTake(_In_ HANDLE ProcessId)
{
    BOOLEAN found = FALSE;
    KIRQL irql;
    ULONG i;

    KeAcquireSpinLock(&RadoNewLock, &irql);
    for (i = 0; i < RADO_NEW_PROCESSES; i++) {
        if (RadoNew[i] == ProcessId) {
            RadoNew[i] = NULL;
            found = TRUE;
            break;
        }
    }
    KeReleaseSpinLock(&RadoNewLock, irql);
    return found;
}

static void RadoTokenFacts(_In_ PEPROCESS Process, _Inout_ RADO_EVENT *Event)
{
    PACCESS_TOKEN token = PsReferencePrimaryToken(Process);
    UCHAR buffer[sizeof(TOKEN_MANDATORY_LABEL) + SECURITY_MAX_SID_SIZE];
    ULONG session = 0;
    ULONG length = 0;
    HANDLE handle = NULL;

    if (NT_SUCCESS(SeQuerySessionIdToken(token, &session))) {
        Event->SessionId = session;
    }
    if (NT_SUCCESS(ObOpenObjectByPointer(token, OBJ_KERNEL_HANDLE, NULL, TOKEN_QUERY,
                                         *SeTokenObjectType, KernelMode, &handle))) {
        if (NT_SUCCESS(ZwQueryInformationToken(handle, TokenIntegrityLevel, buffer, sizeof(buffer),
                                               &length))) {
            PSID sid = ((TOKEN_MANDATORY_LABEL *)buffer)->Label.Sid;
            UCHAR count = *RtlSubAuthorityCountSid(sid);
            if (count > 0) {
                Event->IntegrityRid = *RtlSubAuthoritySid(sid, (ULONG)count - 1);
            }
        }
        ZwClose(handle);
    }
    PsDereferencePrimaryToken(token);
}

static void RadoProcessNotify(_Inout_ PEPROCESS Process, _In_ HANDLE ProcessId,
                              _Inout_opt_ PPS_CREATE_NOTIFY_INFO Info)
{
    RADO_POLICY policy;
    RADO_EVENT *event;
    RADO_REPLY reply;
    PCUNICODE_STRING image;
    ULONG chars;

    if (Info == NULL) {
        RadoProtectForget(Process);
        (void)RadoNewTake(ProcessId);
        return;
    }
    RadoNewAdd(ProcessId);

    /* What the service starts is its own business. */
    if (!RadoActive() || !NT_SUCCESS(Info->CreationStatus) || Info->ImageFileName == NULL ||
        Info->CreatingThreadId.UniqueProcess == Rado.ServiceId) {
        return;
    }
    RadoPolicyGet(&policy);
    image = Info->ImageFileName;
    chars = image->Length / sizeof(WCHAR);
    if (!policy.ProcessGuard ||
        !(RadoIsScriptHost(image->Buffer, chars) || RadoIsWritableLocation(image->Buffer, chars))) {
        return;
    }
    event = RadoEventNew(RadoEventProcessCreate);
    if (event == NULL) {
        return;
    }
    event->ProcessId = HandleToULong(ProcessId);
    event->ParentProcessId = HandleToULong(Info->ParentProcessId);
    RadoTokenFacts(Process, event);
    RadoEventPath(event, image);
    RadoEventExtra(event, Info->CommandLine);
    RADO_COUNT_STAT(ProcessesChecked);

    if (RadoAsk(event, policy.TimeoutMs, &reply) && reply.Verdict == RADO_VERDICT_BLOCK) {
        Info->CreationStatus = STATUS_ACCESS_DENIED;
        RADO_COUNT_STAT(Blocked);
    }
    ExFreePoolWithTag(event, RADO_TAG);
}

static void RadoThreadNotify(_In_ HANDLE ProcessId, _In_ HANDLE ThreadId, _In_ BOOLEAN Create)
{
    HANDLE creator = PsGetCurrentProcessId();
    RADO_POLICY policy;
    RADO_EVENT *event;
    PUNICODE_STRING image = NULL;

    UNREFERENCED_PARAMETER(ThreadId);
    if (!Create || RadoNewTake(ProcessId) || creator == ProcessId || creator == ULongToHandle(4) ||
        !RadoActive()) {
        return;
    }
    RadoPolicyGet(&policy);
    if (!policy.ProcessGuard) {
        return;
    }
    event = RadoEventNew(RadoEventRemoteThread);
    if (event == NULL) {
        return;
    }
    event->TargetProcessId = HandleToULong(ProcessId);
    if (NT_SUCCESS(SeLocateProcessImageName(PsGetCurrentProcess(), &image))) {
        RadoEventPath(event, image);
        ExFreePool(image);
    }
    RadoNotify(event);
}

static void RadoImageNotify(_In_opt_ PUNICODE_STRING FullImageName, _In_ HANDLE ProcessId,
                            _In_ PIMAGE_INFO Info)
{
    RADO_POLICY policy;
    RADO_EVENT *event;

    UNREFERENCED_PARAMETER(ProcessId);
    if (!Info->SystemModeImage || FullImageName == NULL || Rado.ClientPort == NULL) {
        return;
    }
    RadoPolicyGet(&policy);
    if (policy.DriverBlocklist == RADO_BLOCKLIST_OFF) {
        return;
    }
    event = RadoEventNew(RadoEventDriverLoad);
    if (event != NULL) {
        event->Flags |= RADO_FLAG_FROM_KERNEL;
        RadoEventPath(event, FullImageName);
        RadoNotify(event);
    }
}

static BOOLEAN RadoThreadSet;
static BOOLEAN RadoImageSet;
static BOOLEAN RadoProcessSet;

NTSTATUS RadoProcessStart(void)
{
    NTSTATUS status;

    KeInitializeSpinLock(&RadoNewLock);
    status = PsSetCreateProcessNotifyRoutineEx(RadoProcessNotify, FALSE);
    if (!NT_SUCCESS(status)) {
        return status; /* STATUS_ACCESS_DENIED without /INTEGRITYCHECK */
    }
    RadoProcessSet = TRUE;
    status = PsSetCreateThreadNotifyRoutine(RadoThreadNotify);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    RadoThreadSet = TRUE;
    status = PsSetLoadImageNotifyRoutine(RadoImageNotify);
    if (NT_SUCCESS(status)) {
        RadoImageSet = TRUE;
    }
    return status;
}

void RadoProcessStop(void)
{
    if (RadoImageSet) {
        (void)PsRemoveLoadImageNotifyRoutine(RadoImageNotify);
        RadoImageSet = FALSE;
    }
    if (RadoThreadSet) {
        (void)PsRemoveCreateThreadNotifyRoutine(RadoThreadNotify);
        RadoThreadSet = FALSE;
    }
    if (RadoProcessSet) {
        (void)PsSetCreateProcessNotifyRoutineEx(RadoProcessNotify, TRUE);
        RadoProcessSet = FALSE;
    }
}
