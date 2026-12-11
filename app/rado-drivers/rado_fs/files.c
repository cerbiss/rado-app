/*
 * File callbacks.
 *
 *   pre-create        a protected document is about to be opened for change: let the
 *                     service save a copy first (before any handle exists, so there
 *                     is no sharing conflict and truncating opens are covered)
 *   post-create       a file is opened for execution: ask, and cancel the open if bad
 *   write, set-info   forget that the file was clean
 *   cleanup           report a runnable file that was changed
 */
#include "rado_fs.h"

#define RADO_WRITE_ACCESS (FILE_WRITE_DATA | FILE_APPEND_DATA | DELETE | GENERIC_WRITE | GENERIC_ALL)

static BOOLEAN RadoIsProtected(_In_ PCUNICODE_STRING Name)
{
    BOOLEAN inside = FALSE;
    ULONG i;

    FltAcquirePushLockShared(&Rado.Lock);
    for (i = 0; i < Rado.FolderCount && !inside; i++) {
        const UNICODE_STRING *folder = &Rado.Folders[i];
        USHORT chars = folder->Length / sizeof(WCHAR);
        inside = Name->Length > folder->Length && Name->Buffer[chars] == L'\\' &&
                 RtlPrefixUnicodeString(folder, Name, TRUE);
    }
    FltReleasePushLock(&Rado.Lock);
    return inside;
}

static BOOLEAN RadoIsWindowsFile(_In_ PCUNICODE_STRING Name)
{
    return RadoContainsI(Name->Buffer, Name->Length / sizeof(WCHAR), L"\\windows\\") != 0;
}

_Ret_maybenull_ static PRADO_STREAM_CONTEXT RadoContext(_In_ PCFLT_RELATED_OBJECTS Objects,
                                                        _In_ BOOLEAN Create)
{
    PRADO_STREAM_CONTEXT context = NULL;
    PRADO_STREAM_CONTEXT old = NULL;
    NTSTATUS status;

    status = FltGetStreamContext(Objects->Instance, Objects->FileObject, (PFLT_CONTEXT *)&context);
    if (NT_SUCCESS(status)) {
        return context;
    }
    if (!Create || status != STATUS_NOT_FOUND) {
        return NULL;
    }
    status = FltAllocateContext(Rado.Filter, FLT_STREAM_CONTEXT, sizeof(*context), NonPagedPoolNx,
                                (PFLT_CONTEXT *)&context);
    if (!NT_SUCCESS(status)) {
        return NULL;
    }
    context->Changes = 0;
    context->CleanChange = -1;
    context->Generation = 0;
    context->Written = 0;
    status = FltSetStreamContext(Objects->Instance, Objects->FileObject, FLT_SET_CONTEXT_KEEP_IF_EXISTS,
                                 context, (PFLT_CONTEXT *)&old);
    if (NT_SUCCESS(status)) {
        return context;
    }
    FltReleaseContext(context);
    return old; /* someone else set it first; NULL if the volume has no contexts */
}

static void RadoChanged(_In_ PCFLT_RELATED_OBJECTS Objects, _In_ BOOLEAN Report)
{
    PRADO_STREAM_CONTEXT context = RadoContext(Objects, FALSE);
    if (context != NULL) {
        InterlockedIncrement(&context->Changes);
        if (Report) {
            InterlockedExchange(&context->Written, 1);
        }
        FltReleaseContext(context);
    }
}

_Ret_maybenull_ static PFLT_FILE_NAME_INFORMATION RadoName(_In_ PFLT_CALLBACK_DATA Data)
{
    PFLT_FILE_NAME_INFORMATION name = NULL;
    if (!NT_SUCCESS(FltGetFileNameInformation(
            Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &name))) {
        return NULL;
    }
    return name;
}

static FLT_PREOP_CALLBACK_STATUS RadoPreCreate(_Inout_ PFLT_CALLBACK_DATA Data,
                                               _In_ PCFLT_RELATED_OBJECTS Objects,
                                               _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    RADO_POLICY policy;
    PFLT_FILE_NAME_INFORMATION name;
    ULONG options = Data->Iopb->Parameters.Create.Options;
    ULONG disposition = (options >> 24) & 0xFF;
    ACCESS_MASK access;
    FLT_PREOP_CALLBACK_STATUS result = FLT_PREOP_SUCCESS_WITH_CALLBACK;

    *CompletionContext = NULL;
    if (!RadoActive() || FlagOn(Data->Iopb->OperationFlags, SL_OPEN_PAGING_FILE) ||
        FlagOn(Objects->FileObject->Flags, FO_VOLUME_OPEN) || FlagOn(options, FILE_DIRECTORY_FILE)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    RadoPolicyGet(&policy);
    access = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
    if (!policy.ShadowProtected || Data->RequestorMode != UserMode ||
        !(FlagOn(access, RADO_WRITE_ACCESS) || FlagOn(options, FILE_DELETE_ON_CLOSE) ||
          disposition == FILE_SUPERSEDE || disposition == FILE_OVERWRITE ||
          disposition == FILE_OVERWRITE_IF)) {
        return result;
    }

    name = RadoName(Data);
    if (name == NULL) {
        return result;
    }
    if (RadoIsDocumentPath(name->Name.Buffer, name->Name.Length / sizeof(WCHAR)) &&
        RadoIsProtected(&name->Name)) {
        RADO_EVENT *event = RadoEventNew(RadoEventFilePreModify);
        if (event != NULL) {
            RADO_REPLY reply;
            event->ProcessId = FltGetRequestorProcessId(Data);
            RadoEventPath(event, &name->Name);
            if (RadoAsk(event, policy.TimeoutMs, &reply)) {
                RADO_COUNT_STAT(Snapshots);
                if (reply.Verdict == RADO_VERDICT_BLOCK) {
                    RADO_COUNT_STAT(Blocked);
                    Data->IoStatus.Status = STATUS_ACCESS_DENIED;
                    Data->IoStatus.Information = 0;
                    result = FLT_PREOP_COMPLETE;
                }
            }
            ExFreePoolWithTag(event, RADO_TAG);
        }
    }
    FltReleaseFileNameInformation(name);
    return result;
}

static void RadoCancel(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS Objects,
                       _In_ NTSTATUS Status)
{
    FltCancelFileOpen(Objects->Instance, Objects->FileObject);
    Data->IoStatus.Status = Status;
    Data->IoStatus.Information = 0;
    RADO_COUNT_STAT(Blocked);
}

static void RadoJudge(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS Objects,
                      _In_ const RADO_POLICY *Policy)
{
    PRADO_STREAM_CONTEXT context = RadoContext(Objects, TRUE);
    PFLT_FILE_NAME_INFORMATION name = NULL;
    RADO_EVENT *event = NULL;
    RADO_REPLY reply;
    LONG changes = 0;
    LONG generation = Rado.Generation;
    BOOLEAN kernel = Data->RequestorMode == KernelMode;
    ULONG chars;

    if (context != NULL) {
        changes = context->Changes;
        if (Policy->CleanCache && context->CleanChange == changes && context->Generation == generation) {
            RADO_COUNT_STAT(CacheHits);
            goto done;
        }
    }
    name = RadoName(Data);
    if (name == NULL) {
        goto done;
    }
    chars = name->Name.Length / sizeof(WCHAR);
    /* Of the kernel's own opens, only a driver being loaded is of interest. */
    if (kernel && !RadoEndsWithI(name->Name.Buffer, chars, L".sys")) {
        goto done;
    }
    event = RadoEventNew(RadoEventFileExecute);
    if (event == NULL) {
        goto done;
    }
    event->ProcessId = FltGetRequestorProcessId(Data);
    if (kernel) {
        event->Flags |= RADO_FLAG_FROM_KERNEL;
    }
    RadoEventPath(event, &name->Name);
    RADO_COUNT_STAT(FilesChecked);

    if (RadoAsk(event, Policy->TimeoutMs, &reply)) {
        if (reply.Verdict == RADO_VERDICT_BLOCK) {
            RadoCancel(Data, Objects, STATUS_VIRUS_INFECTED);
        } else if (reply.CacheClean && context != NULL && context->Changes == changes) {
            InterlockedExchange(&context->Generation, generation);
            InterlockedExchange(&context->CleanChange, changes);
        }
    } else if (Policy->BlockExecutablesOnTimeout && !kernel && Rado.ClientPort != NULL &&
               !RadoIsWindowsFile(&name->Name) &&
               (RadoIsExecutablePath(name->Name.Buffer, chars) ||
                RadoIsScriptPath(name->Name.Buffer, chars))) {
        /* Fail closed, but never on Windows' own files: that would stop the machine. */
        RadoCancel(Data, Objects, STATUS_ACCESS_DENIED);
    }

done:
    if (event != NULL) {
        ExFreePoolWithTag(event, RADO_TAG);
    }
    if (name != NULL) {
        FltReleaseFileNameInformation(name);
    }
    if (context != NULL) {
        FltReleaseContext(context);
    }
}

static FLT_POSTOP_CALLBACK_STATUS RadoPostCreate(_Inout_ PFLT_CALLBACK_DATA Data,
                                                 _In_ PCFLT_RELATED_OBJECTS Objects,
                                                 _In_opt_ PVOID CompletionContext,
                                                 _In_ FLT_POST_OPERATION_FLAGS Flags)
{
    RADO_POLICY policy;
    ACCESS_MASK access;
    BOOLEAN directory = FALSE;
    BOOLEAN replaced;

    UNREFERENCED_PARAMETER(CompletionContext);
    if (FlagOn(Flags, FLTFL_POST_OPERATION_DRAINING) || !NT_SUCCESS(Data->IoStatus.Status) ||
        Data->IoStatus.Status == STATUS_REPARSE || !RadoActive()) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }
    if (!NT_SUCCESS(FltIsDirectory(Objects->FileObject, Objects->Instance, &directory)) || directory) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    access = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
    replaced = Data->IoStatus.Information == FILE_OVERWRITTEN ||
               Data->IoStatus.Information == FILE_SUPERSEDED ||
               Data->IoStatus.Information == FILE_CREATED;

    /* Watch every handle that can change the file. */
    if (replaced || FlagOn(access, FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_WRITE)) {
        PRADO_STREAM_CONTEXT context = RadoContext(Objects, TRUE);
        if (context != NULL) {
            if (replaced) {
                InterlockedIncrement(&context->Changes);
                InterlockedExchange(&context->Written, 1);
            }
            FltReleaseContext(context);
        }
    }

    RadoPolicyGet(&policy);
    if (policy.ScanOnExecute && FlagOn(access, FILE_EXECUTE) && !replaced) {
        RadoJudge(Data, Objects, &policy);
    }
    return FLT_POSTOP_FINISHED_PROCESSING;
}

static FLT_PREOP_CALLBACK_STATUS RadoPreWrite(_Inout_ PFLT_CALLBACK_DATA Data,
                                              _In_ PCFLT_RELATED_OBJECTS Objects,
                                              _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    *CompletionContext = NULL;
    if (Rado.ClientPort != NULL && KeGetCurrentIrql() <= APC_LEVEL) {
        /* Paging writes carry mapped-memory changes: they invalidate too. */
        RadoChanged(Objects, !FlagOn(Data->Iopb->IrpFlags, IRP_PAGING_IO) && RadoActive());
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static FLT_PREOP_CALLBACK_STATUS RadoPreSetInformation(_Inout_ PFLT_CALLBACK_DATA Data,
                                                       _In_ PCFLT_RELATED_OBJECTS Objects,
                                                       _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    *CompletionContext = NULL;
    if (Rado.ClientPort != NULL) {
        switch (Data->Iopb->Parameters.SetFileInformation.FileInformationClass) {
        case FileRenameInformation:
        case FileRenameInformationEx:
        case FileEndOfFileInformation:
        case FileAllocationInformation:
            RadoChanged(Objects, RadoActive());
            break;
        case FileDispositionInformation:
        case FileDispositionInformationEx:
            RadoChanged(Objects, FALSE);
            break;
        default:
            break;
        }
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static FLT_PREOP_CALLBACK_STATUS RadoPreCleanup(_Inout_ PFLT_CALLBACK_DATA Data,
                                                _In_ PCFLT_RELATED_OBJECTS Objects,
                                                _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    PRADO_STREAM_CONTEXT context;
    RADO_POLICY policy;
    PFLT_FILE_NAME_INFORMATION name;
    LONG written;

    *CompletionContext = NULL;
    if (!RadoActive()) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    context = RadoContext(Objects, FALSE);
    if (context == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    written = InterlockedExchange(&context->Written, 0);
    FltReleaseContext(context);

    RadoPolicyGet(&policy);
    if (!written || !policy.NotifyOnModify) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    name = RadoName(Data); /* after a rename this is the new name */
    if (name != NULL) {
        ULONG chars = name->Name.Length / sizeof(WCHAR);
        if (RadoIsExecutablePath(name->Name.Buffer, chars) || RadoIsScriptPath(name->Name.Buffer, chars)) {
            RADO_EVENT *event = RadoEventNew(RadoEventFileModified);
            if (event != NULL) {
                event->ProcessId = FltGetRequestorProcessId(Data);
                RadoEventPath(event, &name->Name);
                RadoNotify(event);
            }
        }
        FltReleaseFileNameInformation(name);
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

const FLT_CONTEXT_REGISTRATION RadoContexts[] = {
    {FLT_STREAM_CONTEXT, 0, NULL, sizeof(RADO_STREAM_CONTEXT), RADO_TAG, NULL, NULL, NULL},
    {FLT_CONTEXT_END, 0, NULL, 0, 0, NULL, NULL, NULL},
};

const FLT_OPERATION_REGISTRATION RadoOperations[] = {
    {IRP_MJ_CREATE, 0, RadoPreCreate, RadoPostCreate, NULL},
    {IRP_MJ_WRITE, 0, RadoPreWrite, NULL, NULL},
    {IRP_MJ_SET_INFORMATION, 0, RadoPreSetInformation, NULL, NULL},
    {IRP_MJ_CLEANUP, 0, RadoPreCleanup, NULL, NULL},
    {IRP_MJ_OPERATION_END, 0, NULL, NULL, NULL},
};
