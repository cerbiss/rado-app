/*
 * The control device: only SYSTEM may open it, and only once. Settings arrive as
 * IOCTLs; events leave through requests the service keeps pending.
 */
#include <initguid.h>
#include "rado_wfp.h"
#include <wdmsec.h>

#define RADO_MAX_DOMAIN_BYTES (256 * 1024)

DEFINE_GUID(RADO_DEVICE_CLASS, 0x8a1d0100, 0x5e2b, 0x4f0a, 0x9c, 0x1d, 0x52, 0x41, 0x44, 0x4f, 0x01, 0x00);

DRIVER_INITIALIZE DriverEntry;
static DRIVER_UNLOAD RadoUnload;
_Dispatch_type_(IRP_MJ_CREATE) static DRIVER_DISPATCH RadoCreate;
_Dispatch_type_(IRP_MJ_CLEANUP) static DRIVER_DISPATCH RadoCleanup;
_Dispatch_type_(IRP_MJ_CLOSE) static DRIVER_DISPATCH RadoClose;
_Dispatch_type_(IRP_MJ_DEVICE_CONTROL) static DRIVER_DISPATCH RadoControl;

RADO_NET Net;

static NTSTATUS RadoComplete(_Inout_ PIRP Irp, _In_ NTSTATUS Status, _In_ ULONG_PTR Information)
{
    Irp->IoStatus.Status = Status;
    Irp->IoStatus.Information = Information;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return Status;
}

/* ---- cancel-safe queue of waiting requests -------------------------------- */

static void RadoCsqInsert(_In_ PIO_CSQ Csq, _In_ PIRP Irp)
{
    UNREFERENCED_PARAMETER(Csq);
    InsertTailList(&Net.WaitingList, &Irp->Tail.Overlay.ListEntry);
}

static void RadoCsqRemove(_In_ PIO_CSQ Csq, _In_ PIRP Irp)
{
    UNREFERENCED_PARAMETER(Csq);
    RemoveEntryList(&Irp->Tail.Overlay.ListEntry);
}

static PIRP RadoCsqPeek(_In_ PIO_CSQ Csq, _In_opt_ PIRP Irp, _In_opt_ PVOID PeekContext)
{
    PLIST_ENTRY next = Irp == NULL ? Net.WaitingList.Flink : Irp->Tail.Overlay.ListEntry.Flink;

    UNREFERENCED_PARAMETER(Csq);
    UNREFERENCED_PARAMETER(PeekContext);
    return next == &Net.WaitingList ? NULL : CONTAINING_RECORD(next, IRP, Tail.Overlay.ListEntry);
}

_IRQL_raises_(DISPATCH_LEVEL) _IRQL_requires_max_(DISPATCH_LEVEL)
static void RadoCsqLock(_In_ PIO_CSQ Csq, _Out_ _At_(*Irql, _IRQL_saves_) PKIRQL Irql)
{
    UNREFERENCED_PARAMETER(Csq);
    KeAcquireSpinLock(&Net.WaitingLock, Irql);
}

_IRQL_requires_(DISPATCH_LEVEL)
static void RadoCsqUnlock(_In_ PIO_CSQ Csq, _In_ _IRQL_restores_ KIRQL Irql)
{
    UNREFERENCED_PARAMETER(Csq);
    KeReleaseSpinLock(&Net.WaitingLock, Irql);
}

static void RadoCsqCancelled(_In_ PIO_CSQ Csq, _In_ PIRP Irp)
{
    UNREFERENCED_PARAMETER(Csq);
    (void)RadoComplete(Irp, STATUS_CANCELLED, 0);
}

/* Hands queued events to waiting requests until one of the two runs out. */
static void RadoDeliver(void)
{
    for (;;) {
        PIRP irp = NULL;
        KIRQL irql;

        KeAcquireSpinLock(&Net.QueueLock, &irql);
        if (Net.QueueCount > 0) {
            irp = IoCsqRemoveNextIrp(&Net.Waiting, NULL);
            if (irp != NULL) {
                RtlCopyMemory(irp->AssociatedIrp.SystemBuffer, &Net.Queue[Net.QueueHead],
                              sizeof(RADO_NET_EVENT));
                Net.QueueHead = (Net.QueueHead + 1) % RADO_QUEUE;
                Net.QueueCount--;
            }
        }
        KeReleaseSpinLock(&Net.QueueLock, irql);
        if (irp == NULL) {
            return;
        }
        (void)RadoComplete(irp, STATUS_SUCCESS, sizeof(RADO_NET_EVENT));
    }
}

void RadoReport(_In_ const RADO_NET_EVENT *Event)
{
    KIRQL irql;

    KeAcquireSpinLock(&Net.QueueLock, &irql);
    if (Net.QueueCount < RADO_QUEUE) {
        ULONG at = (Net.QueueHead + Net.QueueCount) % RADO_QUEUE;
        Net.Queue[at] = *Event;
        Net.Queue[at].Dropped = Net.Dropped;
        Net.Dropped = 0;
        Net.QueueCount++;
    } else {
        Net.Dropped++;
    }
    KeReleaseSpinLock(&Net.QueueLock, irql);
    RadoDeliver();
}

/* ---- settings --------------------------------------------------------------- */

static NTSTATUS RadoSetRules(_In_reads_bytes_(Length) const void *Input, _In_ ULONG Length)
{
    ULONG count = Length / sizeof(RADO_NET_RULE);
    RADO_NET_RULE *rules = NULL;
    RADO_NET_RULE *old;
    KIRQL irql;
    ULONG i;

    if (Length % sizeof(RADO_NET_RULE) != 0 || count > RADO_MAX_RULES) {
        return STATUS_INVALID_PARAMETER;
    }
    if (count > 0) {
        rules = ExAllocatePool2(POOL_FLAG_NON_PAGED, count * sizeof(RADO_NET_RULE), RADO_TAG);
        if (rules == NULL) {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        RtlCopyMemory(rules, Input, count * sizeof(RADO_NET_RULE));
        for (i = 0; i < count; i++) {
            ULONG most = rules[i].AddressFamily == 4 ? 32 : 128;
            if (rules[i].AppChars > RADO_APP_CHARS || rules[i].PrefixLength > most ||
                rules[i].Action > RADO_NET_BLOCK) {
                ExFreePoolWithTag(rules, RADO_TAG);
                return STATUS_INVALID_PARAMETER;
            }
        }
    }
    irql = ExAcquireSpinLockExclusive(&Net.Lock);
    old = Net.Rules;
    Net.Rules = rules;
    Net.RuleCount = count;
    ExReleaseSpinLockExclusive(&Net.Lock, irql);
    if (old != NULL) {
        ExFreePoolWithTag(old, RADO_TAG);
    }
    return STATUS_SUCCESS;
}

static void RadoSwapDomains(_In_opt_ char *Names, _In_opt_ ULONG *Index, _In_ ULONG Count)
{
    char *oldNames;
    ULONG *oldIndex;
    KIRQL irql;

    irql = ExAcquireSpinLockExclusive(&Net.Lock);
    oldNames = Net.Domains;
    oldIndex = Net.DomainIndex;
    Net.Domains = Names;
    Net.DomainIndex = Index;
    Net.DomainCount = Count;
    ExReleaseSpinLockExclusive(&Net.Lock, irql);
    if (oldNames != NULL) {
        ExFreePoolWithTag(oldNames, RADO_TAG);
    }
    if (oldIndex != NULL) {
        ExFreePoolWithTag(oldIndex, RADO_TAG);
    }
}

static NTSTATUS RadoSetDomains(_In_reads_bytes_(Length) const char *Input, _In_ ULONG Length)
{
    char *names;
    ULONG *index;
    ULONG count = 0;
    ULONG at, i, j, gap;

    if (Length == 0) {
        RadoSwapDomains(NULL, NULL, 0);
        return STATUS_SUCCESS;
    }
    if (Length > RADO_MAX_DOMAIN_BYTES || Input[Length - 1] != '\0') {
        return STATUS_INVALID_PARAMETER;
    }
    names = ExAllocatePool2(POOL_FLAG_NON_PAGED, Length, RADO_TAG);
    index = ExAllocatePool2(POOL_FLAG_NON_PAGED, RADO_MAX_DOMAINS * sizeof(ULONG), RADO_TAG);
    if (names == NULL || index == NULL) {
        if (names != NULL) {
            ExFreePoolWithTag(names, RADO_TAG);
        }
        if (index != NULL) {
            ExFreePoolWithTag(index, RADO_TAG);
        }
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlCopyMemory(names, Input, Length);
    for (at = 0; at < Length && count < RADO_MAX_DOMAINS; at++) {
        if (names[at] != '\0' && (at == 0 || names[at - 1] == '\0')) {
            index[count++] = at;
        }
    }
    /* Shell sort: the search needs the offsets in name order. */
    for (gap = count / 2; gap > 0; gap /= 2) {
        for (i = gap; i < count; i++) {
            ULONG value = index[i];
            for (j = i; j >= gap && RadoDomainCompare(names + index[j - gap], names + value) > 0;
                 j -= gap) {
                index[j] = index[j - gap];
            }
            index[j] = value;
        }
    }
    RadoSwapDomains(names, index, count);
    return STATUS_SUCCESS;
}

static NTSTATUS RadoSetState(_In_ const RADO_NET_STATE *State)
{
    ULONG before;
    KIRQL irql;

    if (State->Version != RADO_PROTOCOL_VERSION) {
        return STATUS_REVISION_MISMATCH;
    }
    irql = ExAcquireSpinLockExclusive(&Net.Lock);
    before = Net.Isolated;
    Net.Isolated = State->Isolated != 0;
    Net.Flags = State->Flags;
    ExReleaseSpinLockExclusive(&Net.Lock, irql);

    return before != (ULONG)(State->Isolated != 0) ? RadoReauthorize() : STATUS_SUCCESS;
}

/* Back to permitting everything. */
static void RadoReset(void)
{
    RADO_NET_STATE off = {RADO_PROTOCOL_VERSION, 0, 0, 0};
    PIRP irp;
    KIRQL irql;

    Net.ServicePid = 0;
    (void)RadoSetState(&off);
    (void)RadoSetRules(NULL, 0);
    RadoSwapDomains(NULL, NULL, 0);
    while ((irp = IoCsqRemoveNextIrp(&Net.Waiting, NULL)) != NULL) {
        (void)RadoComplete(irp, STATUS_CANCELLED, 0);
    }
    KeAcquireSpinLock(&Net.QueueLock, &irql);
    Net.QueueCount = 0;
    Net.Dropped = 0;
    KeReleaseSpinLock(&Net.QueueLock, irql);
}

/* ---- dispatch --------------------------------------------------------------- */

static NTSTATUS RadoCreate(PDEVICE_OBJECT Device, PIRP Irp)
{
    UNREFERENCED_PARAMETER(Device);
    /* A create request runs in the context of the process that is opening. */
    Net.ServicePid = HandleToULong(PsGetCurrentProcessId());
    return RadoComplete(Irp, STATUS_SUCCESS, 0);
}

static NTSTATUS RadoCleanup(PDEVICE_OBJECT Device, PIRP Irp)
{
    UNREFERENCED_PARAMETER(Device);
    RadoReset();
    return RadoComplete(Irp, STATUS_SUCCESS, 0);
}

static NTSTATUS RadoClose(PDEVICE_OBJECT Device, PIRP Irp)
{
    UNREFERENCED_PARAMETER(Device);
    return RadoComplete(Irp, STATUS_SUCCESS, 0);
}

static NTSTATUS RadoControl(PDEVICE_OBJECT Device, PIRP Irp)
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    ULONG input = stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG output = stack->Parameters.DeviceIoControl.OutputBufferLength;
    void *buffer = Irp->AssociatedIrp.SystemBuffer;
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;

    UNREFERENCED_PARAMETER(Device);
    switch (stack->Parameters.DeviceIoControl.IoControlCode) {
    case RADO_IOCTL_SET_STATE:
        status = input == sizeof(RADO_NET_STATE) ? RadoSetState(buffer) : STATUS_INVALID_PARAMETER;
        break;
    case RADO_IOCTL_SET_RULES:
        status = RadoSetRules(buffer, input);
        break;
    case RADO_IOCTL_SET_DOMAINS:
        status = RadoSetDomains(buffer, input);
        break;
    case RADO_IOCTL_GET_EVENT:
        if (output < sizeof(RADO_NET_EVENT)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        IoCsqInsertIrp(&Net.Waiting, Irp, NULL); /* marks it pending */
        RadoDeliver();
        return STATUS_PENDING;
    default:
        break;
    }
    return RadoComplete(Irp, status, 0);
}

/* ---- load and unload -------------------------------------------------------- */

static void RadoDestroy(void)
{
    UNICODE_STRING link = RTL_CONSTANT_STRING(RADO_WFP_LINK);

    RadoFilterStop();
    if (Net.Device != NULL) {
        (void)IoDeleteSymbolicLink(&link);
        IoDeleteDevice(Net.Device);
        Net.Device = NULL;
    }
    if (Net.Queue != NULL) {
        ExFreePoolWithTag(Net.Queue, RADO_TAG);
        Net.Queue = NULL;
    }
}

static void RadoUnload(PDRIVER_OBJECT Driver)
{
    UNREFERENCED_PARAMETER(Driver);
    RadoDestroy();
}

_Use_decl_annotations_
NTSTATUS DriverEntry(PDRIVER_OBJECT Driver, PUNICODE_STRING RegistryPath)
{
    UNICODE_STRING name = RTL_CONSTANT_STRING(RADO_WFP_DEVICE);
    UNICODE_STRING link = RTL_CONSTANT_STRING(RADO_WFP_LINK);
    NTSTATUS status;

    UNREFERENCED_PARAMETER(RegistryPath);
    InitializeListHead(&Net.WaitingList);
    KeInitializeSpinLock(&Net.WaitingLock);
    KeInitializeSpinLock(&Net.QueueLock);
    status = IoCsqInitialize(&Net.Waiting, RadoCsqInsert, RadoCsqRemove, RadoCsqPeek, RadoCsqLock,
                             RadoCsqUnlock, RadoCsqCancelled);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    Net.Queue = ExAllocatePool2(POOL_FLAG_NON_PAGED, RADO_QUEUE * sizeof(RADO_NET_EVENT), RADO_TAG);
    if (Net.Queue == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    status = IoCreateDeviceSecure(Driver, 0, &name, RADO_IOCTL_TYPE, FILE_DEVICE_SECURE_OPEN, TRUE,
                                  &SDDL_DEVOBJ_SYS_ALL, &RADO_DEVICE_CLASS, &Net.Device);
    if (!NT_SUCCESS(status)) {
        Net.Device = NULL;
        RadoDestroy();
        return status;
    }
    status = IoCreateSymbolicLink(&link, &name);
    if (NT_SUCCESS(status)) {
        status = RadoFilterStart(Net.Device);
    }
    if (!NT_SUCCESS(status)) {
        RadoDestroy();
        return status;
    }
    Driver->DriverUnload = RadoUnload;
    Driver->MajorFunction[IRP_MJ_CREATE] = RadoCreate;
    Driver->MajorFunction[IRP_MJ_CLEANUP] = RadoCleanup;
    Driver->MajorFunction[IRP_MJ_CLOSE] = RadoClose;
    Driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = RadoControl;
    Net.Device->Flags &= ~DO_DEVICE_INITIALIZING;
    return STATUS_SUCCESS;
}
