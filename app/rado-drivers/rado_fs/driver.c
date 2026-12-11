/* Load, attach and unload. */
#include "rado_fs.h"

DRIVER_INITIALIZE DriverEntry;

RADO_GLOBALS Rado;

static void RadoStop(void)
{
    /* Callbacks first, so nothing new is sent; then the port; then the filter. */
    RadoProtectStop();
    RadoRegistryStop();
    RadoProcessStop();
    RadoPortStop();
    if (Rado.Filter != NULL) {
        FltUnregisterFilter(Rado.Filter);
        Rado.Filter = NULL;
    }
    RadoSettingsClear();
}

static NTSTATUS RadoUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags)
{
    RADO_POLICY policy;

    RadoPolicyGet(&policy);
    /* `fltmc unload` is refused while self-protection is on and the service is up. */
    if (!FlagOn(Flags, FLTFL_FILTER_UNLOAD_MANDATORY) && policy.SelfProtect &&
        Rado.ClientPort != NULL) {
        return STATUS_FLT_DO_NOT_DETACH;
    }
    RadoStop();
    return STATUS_SUCCESS;
}

static NTSTATUS RadoAttach(_In_ PCFLT_RELATED_OBJECTS Objects, _In_ FLT_INSTANCE_SETUP_FLAGS Flags,
                           _In_ DEVICE_TYPE DeviceType, _In_ FLT_FILESYSTEM_TYPE FileSystem)
{
    UNREFERENCED_PARAMETER(Objects);
    UNREFERENCED_PARAMETER(Flags);

    /* Local disks only. */
    if (DeviceType != FILE_DEVICE_DISK_FILE_SYSTEM ||
        (FileSystem != FLT_FSTYPE_NTFS && FileSystem != FLT_FSTYPE_REFS &&
         FileSystem != FLT_FSTYPE_FAT && FileSystem != FLT_FSTYPE_EXFAT)) {
        return STATUS_FLT_DO_NOT_ATTACH;
    }
    return STATUS_SUCCESS;
}

static const FLT_REGISTRATION RadoRegistration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,
    RadoContexts,
    RadoOperations,
    RadoUnload,
    RadoAttach,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
};

_Use_decl_annotations_
NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;

    UNREFERENCED_PARAMETER(RegistryPath);
    FltInitializePushLock(&Rado.Lock);

    status = FltRegisterFilter(DriverObject, &RadoRegistration, &Rado.Filter);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = RadoPortStart();
    if (NT_SUCCESS(status)) {
        status = RadoProcessStart();
    }
    if (NT_SUCCESS(status)) {
        status = RadoRegistryStart(DriverObject);
    }
    if (NT_SUCCESS(status)) {
        status = RadoProtectStart();
    }
    if (NT_SUCCESS(status)) {
        status = FltStartFiltering(Rado.Filter);
    }
    if (!NT_SUCCESS(status)) {
        RadoStop();
    }
    return status;
}
