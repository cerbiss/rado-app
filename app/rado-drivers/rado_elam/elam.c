/*
 * rado_elam: early-launch anti-malware driver. Windows asks it about every boot-start
 * driver before running it; it refuses the ones on its list (or only records them, in
 * audit mode). It never calls a driver "good": anything not listed is "unknown", and
 * Windows' own boot policy applies.
 *
 * Windows loads an ELAM driver at boot only if its signature carries the early-launch
 * purpose: from Microsoft for real machines, or a test certificate in test-signing mode.
 */
#include <ntddk.h>

#include "../include/rado_elam_policy.h"

#define RADO_TAG 'edaR'
#define RADO_MAX_POLICY (64 * 1024)
#define RADO_LOG(...) DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "RADO ELAM: " __VA_ARGS__)

DRIVER_INITIALIZE DriverEntry;
static DRIVER_UNLOAD RadoUnload;

static PVOID RadoRegistration;
static UCHAR *RadoPolicy;
static ULONG RadoPolicySize;

/* The ELAM hive is the only data available this early. */
static void RadoLoadPolicy(void)
{
    UNICODE_STRING path = RTL_CONSTANT_STRING(L"\\Registry\\Machine\\ELAM\\RADO");
    UNICODE_STRING value = RTL_CONSTANT_STRING(L"Policy");
    PKEY_VALUE_PARTIAL_INFORMATION info = NULL;
    OBJECT_ATTRIBUTES attributes;
    HANDLE key = NULL;
    ULONG size = 0;
    NTSTATUS status;

    InitializeObjectAttributes(&attributes, &path, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    if (!NT_SUCCESS(ZwOpenKey(&key, KEY_QUERY_VALUE, &attributes))) {
        return;
    }
    status = ZwQueryValueKey(key, &value, KeyValuePartialInformation, NULL, 0, &size);
    if (status == STATUS_BUFFER_TOO_SMALL && size <= RADO_MAX_POLICY) {
        info = ExAllocatePool2(POOL_FLAG_PAGED, size, RADO_TAG);
    }
    if (info != NULL &&
        NT_SUCCESS(ZwQueryValueKey(key, &value, KeyValuePartialInformation, info, size, &size)) &&
        info->Type == REG_BINARY && RadoElamValid(info->Data, info->DataLength)) {
        /* Non-paged: the callback may run while paging is not yet available. */
        RadoPolicy = ExAllocatePool2(POOL_FLAG_NON_PAGED, info->DataLength, RADO_TAG);
        if (RadoPolicy != NULL) {
            RtlCopyMemory(RadoPolicy, info->Data, info->DataLength);
            RadoPolicySize = info->DataLength;
        }
    }
    if (info != NULL) {
        ExFreePoolWithTag(info, RADO_TAG);
    }
    ZwClose(key);
}

static void RadoBootDriver(_In_opt_ PVOID Context, _In_ BDCB_CALLBACK_TYPE Type,
                           _Inout_ PBDCB_IMAGE_INFORMATION Image)
{
    const RADO_ELAM_HEADER *header = (const RADO_ELAM_HEADER *)RadoPolicy;

    UNREFERENCED_PARAMETER(Context);
    /* Status updates carry a different structure and need no action. */
    if (Type != BdCbInitializeImage || RadoPolicy == NULL) {
        return;
    }
    if (!RadoElamListed(RadoPolicy, RadoPolicySize, RADO_ELAM_IMAGE_HASH, Image->ImageHash,
                        Image->ImageHashLength) &&
        !RadoElamListed(RadoPolicy, RadoPolicySize, RADO_ELAM_CERT_THUMBPRINT,
                        Image->CertificateThumbprint, Image->CertificateThumbprintLength)) {
        return;
    }
    if (header->Mode == RADO_ELAM_BLOCK) {
        Image->Classification = BdCbClassificationKnownBadImage;
        RADO_LOG("refused %wZ\n", &Image->ImageName);
    } else {
        RADO_LOG("listed, audit only: %wZ\n", &Image->ImageName);
    }
}

static void RadoUnload(PDRIVER_OBJECT Driver)
{
    UNREFERENCED_PARAMETER(Driver);
    if (RadoRegistration != NULL) {
        IoUnregisterBootDriverCallback(RadoRegistration);
        RadoRegistration = NULL;
    }
    if (RadoPolicy != NULL) {
        ExFreePoolWithTag(RadoPolicy, RADO_TAG);
        RadoPolicy = NULL;
    }
}

_Use_decl_annotations_
NTSTATUS DriverEntry(PDRIVER_OBJECT Driver, PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(RegistryPath);
    RadoLoadPolicy();
    Driver->DriverUnload = RadoUnload;
    RadoRegistration = IoRegisterBootDriverCallback(RadoBootDriver, NULL);
    if (RadoRegistration == NULL) {
        RadoUnload(Driver);
        return STATUS_UNSUCCESSFUL;
    }
    return STATUS_SUCCESS;
}
