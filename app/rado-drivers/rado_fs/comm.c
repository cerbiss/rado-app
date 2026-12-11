/* The communication port: settings come in, questions and reports go out. */
#include "rado_fs.h"

#define RADO_MAX_QUEUED 256
#define RADO_NOTIFY_TIMEOUT_MS 200

BOOLEAN RadoCallerIsSystem(void)
{
    PACCESS_TOKEN token = PsReferencePrimaryToken(PsGetCurrentProcess());
    PTOKEN_USER user = NULL;
    BOOLEAN system = FALSE;

    if (NT_SUCCESS(SeQueryInformationToken(token, TokenUser, (PVOID *)&user))) {
        system = RtlEqualSid(user->User.Sid, SeExports->SeLocalSystemSid);
        ExFreePool(user);
    }
    PsDereferencePrimaryToken(token);
    return system;
}

BOOLEAN RadoActive(void)
{
    return Rado.ClientPort != NULL && PsGetCurrentProcess() != Rado.Service;
}

void RadoPolicyGet(_Out_ RADO_POLICY *Policy)
{
    FltAcquirePushLockShared(&Rado.Lock);
    *Policy = Rado.Policy;
    FltReleasePushLock(&Rado.Lock);
}

/* Entries below FolderCount are always filled; the analyser cannot see that. */
#pragma warning(push)
#pragma warning(disable : 6001)
static void RadoFoldersClearLocked(void)
{
    ULONG i;
    for (i = 0; i < Rado.FolderCount && i < RADO_MAX_PROTECTED_FOLDERS; i++) {
        if (Rado.Folders[i].Buffer != NULL) {
            ExFreePoolWithTag(Rado.Folders[i].Buffer, RADO_TAG);
        }
        RtlZeroMemory(&Rado.Folders[i], sizeof(Rado.Folders[i]));
    }
    Rado.FolderCount = 0;
}
#pragma warning(pop)

void RadoSettingsClear(void)
{
    FltAcquirePushLockExclusive(&Rado.Lock);
    RtlZeroMemory(&Rado.Policy, sizeof(Rado.Policy));
    RadoFoldersClearLocked();
    FltReleasePushLock(&Rado.Lock);
    RadoProtectClear();
    InterlockedIncrement(&Rado.Generation);
}

static NTSTATUS RadoFolderAdd(_In_reads_(RADO_PATH_CHARS) const WCHAR *Path)
{
    size_t chars = wcsnlen(Path, RADO_PATH_CHARS);
    PWCHAR copy;
    NTSTATUS status = STATUS_SUCCESS;

    while (chars > 0 && Path[chars - 1] == L'\\') {
        chars--;
    }
    if (chars == 0 || chars >= RADO_PATH_CHARS) {
        return STATUS_INVALID_PARAMETER;
    }
    copy = ExAllocatePool2(POOL_FLAG_PAGED, chars * sizeof(WCHAR), RADO_TAG);
    if (copy == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlCopyMemory(copy, Path, chars * sizeof(WCHAR));

    FltAcquirePushLockExclusive(&Rado.Lock);
    if (Rado.FolderCount < RADO_MAX_PROTECTED_FOLDERS) {
        UNICODE_STRING *folder = &Rado.Folders[Rado.FolderCount++];
        folder->Buffer = copy;
        folder->Length = folder->MaximumLength = (USHORT)(chars * sizeof(WCHAR));
        copy = NULL;
    } else {
        status = STATUS_QUOTA_EXCEEDED;
    }
    FltReleasePushLock(&Rado.Lock);

    if (copy != NULL) {
        ExFreePoolWithTag(copy, RADO_TAG);
    }
    return status;
}

static NTSTATUS RadoApply(_In_ const RADO_COMMAND *Command)
{
    switch (Command->Kind) {
    case RadoCommandSetPolicy: {
        RADO_POLICY policy = Command->Policy;
        policy.TimeoutMs = min(max(policy.TimeoutMs, 100), 30000);
        FltAcquirePushLockExclusive(&Rado.Lock);
        Rado.Policy = policy;
        FltReleasePushLock(&Rado.Lock);
        return STATUS_SUCCESS;
    }
    case RadoCommandClearFolders:
        FltAcquirePushLockExclusive(&Rado.Lock);
        RadoFoldersClearLocked();
        FltReleasePushLock(&Rado.Lock);
        return STATUS_SUCCESS;
    case RadoCommandAddFolder:
        return RadoFolderAdd(Command->Path);
    case RadoCommandProtectProcess:
        return RadoProtectAdd(ULongToHandle(Command->ProcessId), Command->ProtectLevel);
    case RadoCommandFlushCache:
        InterlockedIncrement(&Rado.Generation);
        return STATUS_SUCCESS;
    case RadoCommandGetStats:
        return STATUS_SUCCESS;
    default:
        return STATUS_INVALID_PARAMETER;
    }
}

static NTSTATUS RadoMessage(_In_opt_ PVOID PortCookie,
                            _In_reads_bytes_opt_(InputLength) PVOID Input, _In_ ULONG InputLength,
                            _Out_writes_bytes_to_opt_(OutputLength, *Returned) PVOID Output,
                            _In_ ULONG OutputLength, _Out_ PULONG Returned)
{
    RADO_COMMAND *command;
    NTSTATUS status;
    ULONG kind;

    UNREFERENCED_PARAMETER(PortCookie);
    *Returned = 0;

    if (Input == NULL || InputLength != sizeof(RADO_COMMAND)) {
        return STATUS_INVALID_PARAMETER;
    }
    command = ExAllocatePool2(POOL_FLAG_PAGED, sizeof(*command), RADO_TAG);
    if (command == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    /* The buffers are user addresses: capture once, then use only the copy. */
    __try {
        ProbeForRead(Input, InputLength, 1);
        RtlCopyMemory(command, Input, sizeof(*command));
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        ExFreePoolWithTag(command, RADO_TAG);
        return GetExceptionCode();
    }

    kind = command->Kind;
    status = command->Version == RADO_PROTOCOL_VERSION ? RadoApply(command) : STATUS_REVISION_MISMATCH;
    ExFreePoolWithTag(command, RADO_TAG);

    if (NT_SUCCESS(status) && kind == RadoCommandGetStats) {
        if (Output == NULL || OutputLength < sizeof(Rado.Stats)) {
            return STATUS_BUFFER_TOO_SMALL;
        }
        __try {
#pragma warning(suppress : 6001) /* probing reads nothing from the output buffer */
            ProbeForWrite(Output, OutputLength, 1);
            RtlCopyMemory(Output, &Rado.Stats, sizeof(Rado.Stats));
            *Returned = sizeof(Rado.Stats);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            status = GetExceptionCode();
        }
    }
    return status;
}

static NTSTATUS RadoConnect(_In_ PFLT_PORT ClientPort, _In_opt_ PVOID ServerCookie,
                            _In_reads_bytes_opt_(Size) PVOID Context, _In_ ULONG Size,
                            _Outptr_result_maybenull_ PVOID *PortCookie)
{
    UNREFERENCED_PARAMETER(ServerCookie);
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(Size);
    *PortCookie = NULL;

    /* Whoever connects is exempt from every check, so only SYSTEM may. */
    if (!RadoCallerIsSystem()) {
        return STATUS_ACCESS_DENIED;
    }
    Rado.Service = PsGetCurrentProcess();
    ObReferenceObject(Rado.Service);
    Rado.ServiceId = PsGetCurrentProcessId();
    Rado.ClientPort = ClientPort;
    return STATUS_SUCCESS;
}

static void RadoDisconnect(_In_opt_ PVOID PortCookie)
{
    PEPROCESS service;

    UNREFERENCED_PARAMETER(PortCookie);
    FltCloseClientPort(Rado.Filter, &Rado.ClientPort);
    RadoSettingsClear();
    service = InterlockedExchangePointer((volatile PVOID *)&Rado.Service, NULL);
    Rado.ServiceId = NULL;
    if (service != NULL) {
        ObDereferenceObject(service);
    }
}

NTSTATUS RadoPortStart(void)
{
    UNICODE_STRING name = RTL_CONSTANT_STRING(RADO_PORT_NAME);
    PSECURITY_DESCRIPTOR descriptor;
    OBJECT_ATTRIBUTES attributes;
    NTSTATUS status;

    status = FltBuildDefaultSecurityDescriptor(&descriptor, FLT_PORT_ALL_ACCESS);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    InitializeObjectAttributes(&attributes, &name, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL,
                               descriptor);
    status = FltCreateCommunicationPort(Rado.Filter, &Rado.ServerPort, &attributes, NULL,
                                        RadoConnect, RadoDisconnect, RadoMessage, 1);
    FltFreeSecurityDescriptor(descriptor);
    return status;
}

void RadoPortStop(void)
{
    if (Rado.ServerPort != NULL) {
        FltCloseCommunicationPort(Rado.ServerPort);
        Rado.ServerPort = NULL;
    }
}

_Ret_maybenull_ RADO_EVENT *RadoEventNew(_In_ ULONG Kind)
{
    RADO_EVENT *event = ExAllocatePool2(POOL_FLAG_PAGED, sizeof(*event), RADO_TAG);
    if (event != NULL) {
        event->Version = RADO_PROTOCOL_VERSION;
        event->Kind = Kind;
        event->ProcessId = HandleToULong(PsGetCurrentProcessId());
    }
    return event;
}

static ULONG RadoCopy(_Out_writes_(Capacity) PWCHAR To, _In_ ULONG Capacity,
                      _In_opt_ PCUNICODE_STRING From, _Inout_ PULONG Flags)
{
    ULONG chars = 0;

    if (From != NULL && From->Buffer != NULL) {
        chars = From->Length / sizeof(WCHAR);
        if (chars >= Capacity) {
            chars = Capacity - 1;
            *Flags |= RADO_FLAG_TRUNCATED;
        }
        __try {
            RtlCopyMemory(To, From->Buffer, chars * sizeof(WCHAR));
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            chars = 0;
        }
    }
    To[chars] = L'\0';
    return chars;
}

void RadoEventPath(_Inout_ RADO_EVENT *Event, _In_opt_ PCUNICODE_STRING Path)
{
    Event->PathChars = RadoCopy(Event->Path, RADO_PATH_CHARS, Path, &Event->Flags);
}

void RadoEventExtra(_Inout_ RADO_EVENT *Event, _In_opt_ PCUNICODE_STRING Extra)
{
    Event->ExtraChars = RadoCopy(Event->Extra, RADO_EXTRA_CHARS, Extra, &Event->Flags);
}

BOOLEAN RadoAsk(_Inout_ RADO_EVENT *Event, _In_ ULONG TimeoutMs, _Out_ RADO_REPLY *Reply)
{
    ULONG length = sizeof(*Reply);
    LARGE_INTEGER timeout;
    NTSTATUS status;

    RtlZeroMemory(Reply, sizeof(*Reply));
    timeout.QuadPart = -10000LL * (LONGLONG)TimeoutMs;
    Event->Flags |= RADO_FLAG_REPLY_EXPECTED;
    status = FltSendMessage(Rado.Filter, &Rado.ClientPort, Event, sizeof(*Event), Reply, &length,
                            &timeout);
    if (status == STATUS_TIMEOUT) { /* a success code: test it first */
        RADO_COUNT_STAT(Timeouts);
        return FALSE;
    }
    return NT_SUCCESS(status) && length >= sizeof(*Reply) && Reply->Version == RADO_PROTOCOL_VERSION;
}

static void RadoNotifyWorker(_In_ PFLT_GENERIC_WORKITEM Item, _In_ PVOID Filter,
                             _In_opt_ PVOID Context)
{
    RADO_EVENT *event = Context;
    LARGE_INTEGER timeout;

    UNREFERENCED_PARAMETER(Filter);
    if (event != NULL) {
        timeout.QuadPart = -10000LL * RADO_NOTIFY_TIMEOUT_MS;
        (void)FltSendMessage(Rado.Filter, &Rado.ClientPort, event, sizeof(*event), NULL, NULL,
                             &timeout);
        ExFreePoolWithTag(event, RADO_TAG);
    }
    InterlockedDecrement(&Rado.Notifications);
    FltFreeGenericWorkItem(Item);
}

void RadoNotify(_In_ RADO_EVENT *Event)
{
    PFLT_GENERIC_WORKITEM item = NULL;

    /* A flood must not eat the pool: past the limit, reports are dropped. */
    if (InterlockedIncrement(&Rado.Notifications) <= RADO_MAX_QUEUED) {
        item = FltAllocateGenericWorkItem();
    }
    if (item != NULL &&
        NT_SUCCESS(FltQueueGenericWorkItem(item, Rado.Filter, RadoNotifyWorker, DelayedWorkQueue,
                                           Event))) {
        return;
    }
    if (item != NULL) {
        FltFreeGenericWorkItem(item);
    }
    InterlockedDecrement(&Rado.Notifications);
    ExFreePoolWithTag(Event, RADO_TAG);
}
