/*
 * Changes to the places that make something start by itself. In monitor mode they are
 * reported; in block mode the service is asked first. Kernel-mode callers pass.
 */
#include "rado_fs.h"

static LARGE_INTEGER RadoCookie;
static BOOLEAN RadoRegistered;

/* Appends "=data" for string values, so the service can read what will be run. */
static void RadoAppendData(_Inout_ RADO_EVENT *Event, _In_ ULONG Type, _In_opt_ PVOID Data,
                           _In_ ULONG Size)
{
    ULONG at = Event->ExtraChars;
    ULONG chars = Size / sizeof(WCHAR);
    ULONG room;
    ULONG i;

    if (Data == NULL || chars == 0 || (Type != REG_SZ && Type != REG_EXPAND_SZ && Type != REG_MULTI_SZ) ||
        at + 2 >= RADO_EXTRA_CHARS) {
        return;
    }
    room = RADO_EXTRA_CHARS - at - 2;
    if (chars > room) {
        chars = room;
        Event->Flags |= RADO_FLAG_TRUNCATED;
    }
    Event->Extra[at++] = L'=';
    __try {
        RtlCopyMemory(&Event->Extra[at], Data, chars * sizeof(WCHAR));
        while (chars > 0 && Event->Extra[at + chars - 1] == L'\0') {
            chars--;
        }
        for (i = 0; i < chars; i++) {
            if (Event->Extra[at + i] == L'\0') {
                Event->Extra[at + i] = L' ';
            }
        }
        at += chars;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        at--;
    }
    Event->Extra[at] = L'\0';
    Event->ExtraChars = at;
}

/* Full name of a key being created, or FALSE if it already exists or cannot be read. */
static BOOLEAN RadoNewKeyName(_In_ const REG_CREATE_KEY_INFORMATION *Info, _Out_ PUNICODE_STRING Out,
                              _Out_writes_(Capacity) PWCHAR Buffer, _In_ USHORT Capacity)
{
    PCUNICODE_STRING root = NULL;
    OBJECT_ATTRIBUTES attributes;
    HANDLE key = NULL;
    NTSTATUS status = STATUS_SUCCESS;

    RtlInitEmptyUnicodeString(Out, Buffer, (USHORT)(Capacity * sizeof(WCHAR)));
    __try {
        PCUNICODE_STRING name = Info->CompleteName;
        if (name == NULL || name->Length == 0) {
            return FALSE;
        }
        if (name->Buffer[0] != L'\\') {
            if (!NT_SUCCESS(CmCallbackGetKeyObjectIDEx(&RadoCookie, Info->RootObject, NULL, &root, 0))) {
                return FALSE;
            }
            status = RtlAppendUnicodeStringToString(Out, root);
            if (NT_SUCCESS(status)) {
                status = RtlAppendUnicodeToString(Out, L"\\");
            }
        }
        if (NT_SUCCESS(status)) {
            status = RtlAppendUnicodeStringToString(Out, name);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
    }
    if (root != NULL) {
        CmCallbackReleaseKeyObjectIDEx(root);
    }
    if (!NT_SUCCESS(status)) {
        return FALSE;
    }
    /* RegCreateKey is also how programs open keys: only a really new one matters. */
    InitializeObjectAttributes(&attributes, Out, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    status = ZwOpenKey(&key, KEY_QUERY_VALUE, &attributes);
    if (NT_SUCCESS(status)) {
        ZwClose(key);
        return FALSE;
    }
    return status == STATUS_OBJECT_NAME_NOT_FOUND;
}

static NTSTATUS RadoDecide(_In_ RADO_EVENT *Event, _In_ const RADO_POLICY *Policy)
{
    RADO_REPLY reply;
    NTSTATUS status = STATUS_SUCCESS;

    RADO_COUNT_STAT(RegistryChecks);
    if (Policy->RegistryGuard != RADO_REGISTRY_BLOCK) {
        RadoNotify(Event);
        return STATUS_SUCCESS;
    }
    if (RadoAsk(Event, Policy->TimeoutMs, &reply) && reply.Verdict == RADO_VERDICT_BLOCK) {
        status = STATUS_ACCESS_DENIED;
        RADO_COUNT_STAT(Blocked);
    }
    ExFreePoolWithTag(Event, RADO_TAG);
    return status;
}

static NTSTATUS RadoRegistryCallback(_In_ PVOID Context, _In_opt_ PVOID Argument1,
                                     _In_opt_ PVOID Argument2)
{
    REG_NOTIFY_CLASS operation = (REG_NOTIFY_CLASS)(ULONG_PTR)Argument1;
    RADO_POLICY policy;
    PCUNICODE_STRING key = NULL;
    UNICODE_STRING valueName = {0};
    PVOID object = NULL;
    PVOID data = NULL;
    ULONG type = 0;
    ULONG size = 0;
    RADO_EVENT *event = NULL;

    UNREFERENCED_PARAMETER(Context);
    if ((operation != RegNtPreSetValueKey && operation != RegNtPreDeleteKey &&
         operation != RegNtPreCreateKeyEx) ||
        Argument2 == NULL || ExGetPreviousMode() == KernelMode || !RadoActive()) {
        return STATUS_SUCCESS;
    }
    RadoPolicyGet(&policy);
    if (policy.RegistryGuard == RADO_REGISTRY_OFF) {
        return STATUS_SUCCESS;
    }

    if (operation == RegNtPreCreateKeyEx) {
        PWCHAR buffer = ExAllocatePool2(POOL_FLAG_PAGED, RADO_PATH_CHARS * sizeof(WCHAR), RADO_TAG);
        UNICODE_STRING name;
        if (buffer == NULL) {
            return STATUS_SUCCESS;
        }
        if (RadoNewKeyName(Argument2, &name, buffer, RADO_PATH_CHARS) &&
            RadoIsPersistence(name.Buffer, name.Length / sizeof(WCHAR), NULL, 0)) {
            event = RadoEventNew(RadoEventRegistryWrite);
            if (event != NULL) {
                event->Flags |= RADO_FLAG_REGISTRY_CREATE;
                RadoEventPath(event, &name);
            }
        }
        ExFreePoolWithTag(buffer, RADO_TAG);
        return event == NULL ? STATUS_SUCCESS : RadoDecide(event, &policy);
    }

    if (operation == RegNtPreSetValueKey) {
        const REG_SET_VALUE_KEY_INFORMATION *info = Argument2;
        object = info->Object;
        type = info->Type;
        data = info->Data;
        size = info->DataSize;
        if (info->ValueName != NULL) {
            valueName = *info->ValueName;
        }
    } else {
        object = ((const REG_DELETE_KEY_INFORMATION *)Argument2)->Object;
    }

    if (!NT_SUCCESS(CmCallbackGetKeyObjectIDEx(&RadoCookie, object, NULL, &key, 0))) {
        return STATUS_SUCCESS;
    }
    __try {
        if (RadoIsPersistence(key->Buffer, key->Length / sizeof(WCHAR),
                              operation == RegNtPreDeleteKey ? NULL
                                  : (valueName.Buffer != NULL ? valueName.Buffer : L""),
                              valueName.Length / sizeof(WCHAR))) {
            event = RadoEventNew(RadoEventRegistryWrite);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        event = NULL;
    }
    if (event != NULL) {
        RadoEventPath(event, key);
        if (operation == RegNtPreDeleteKey) {
            event->Flags |= RADO_FLAG_REGISTRY_DELETE;
        } else {
            RadoEventExtra(event, &valueName);
            RadoAppendData(event, type, data, size);
        }
    }
    CmCallbackReleaseKeyObjectIDEx(key);
    return event == NULL ? STATUS_SUCCESS : RadoDecide(event, &policy);
}

NTSTATUS RadoRegistryStart(_In_ PDRIVER_OBJECT Driver)
{
    UNICODE_STRING altitude = RTL_CONSTANT_STRING(RADO_ALTITUDE);
    NTSTATUS status =
        CmRegisterCallbackEx(RadoRegistryCallback, &altitude, Driver, NULL, &RadoCookie, NULL);
    RadoRegistered = NT_SUCCESS(status);
    return status;
}

void RadoRegistryStop(void)
{
    if (RadoRegistered) {
        (void)CmUnRegisterCallback(RadoCookie);
        RadoRegistered = FALSE;
    }
}
