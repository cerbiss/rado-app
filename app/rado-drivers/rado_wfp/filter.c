/* Filter engine registration and the classify functions. */
#include <initguid.h>
#include "rado_wfp.h"

#define RADO_PEEK 2048

DEFINE_GUID(RADO_SUBLAYER, 0x8a1d0001, 0x5e2b, 0x4f0a, 0x9c, 0x1d, 0x52, 0x41, 0x44, 0x4f, 0x00, 0x00);
DEFINE_GUID(RADO_CONNECT_V4, 0x8a1d0002, 0x5e2b, 0x4f0a, 0x9c, 0x1d, 0x52, 0x41, 0x44, 0x4f, 0x00, 0x01);
DEFINE_GUID(RADO_CONNECT_V6, 0x8a1d0003, 0x5e2b, 0x4f0a, 0x9c, 0x1d, 0x52, 0x41, 0x44, 0x4f, 0x00, 0x02);
DEFINE_GUID(RADO_ACCEPT_V4, 0x8a1d0004, 0x5e2b, 0x4f0a, 0x9c, 0x1d, 0x52, 0x41, 0x44, 0x4f, 0x00, 0x03);
DEFINE_GUID(RADO_ACCEPT_V6, 0x8a1d0005, 0x5e2b, 0x4f0a, 0x9c, 0x1d, 0x52, 0x41, 0x44, 0x4f, 0x00, 0x04);
DEFINE_GUID(RADO_STREAM_V4, 0x8a1d0006, 0x5e2b, 0x4f0a, 0x9c, 0x1d, 0x52, 0x41, 0x44, 0x4f, 0x00, 0x05);
DEFINE_GUID(RADO_STREAM_V6, 0x8a1d0007, 0x5e2b, 0x4f0a, 0x9c, 0x1d, 0x52, 0x41, 0x44, 0x4f, 0x00, 0x06);

/* Where the facts sit among the fixed values of each layer. */
typedef struct RADO_FIELDS {
    UINT32 Address, RemotePort, LocalPort, Protocol, App, Flags;
} RADO_FIELDS;

#define RADO_ALE(layer)                                                                        \
    {FWPS_FIELD_##layer##_IP_REMOTE_ADDRESS, FWPS_FIELD_##layer##_IP_REMOTE_PORT,              \
     FWPS_FIELD_##layer##_IP_LOCAL_PORT, FWPS_FIELD_##layer##_IP_PROTOCOL,                     \
     FWPS_FIELD_##layer##_ALE_APP_ID, FWPS_FIELD_##layer##_FLAGS}

static BOOLEAN RadoRuleMatches(_In_ const RADO_NET_RULE *Rule, _In_ const RADO_NET_EVENT *Event)
{
    ULONG bytes = Event->AddressFamily == 4 ? 4 : 16;
    ULONG port = Event->Direction == RADO_NET_OUTBOUND ? Event->RemotePort : Event->LocalPort;

    if (!(Rule->Direction & Event->Direction)) {
        return FALSE;
    }
    if (Rule->Protocol != 0 && Rule->Protocol != Event->Protocol) {
        return FALSE;
    }
    if (Rule->Port != 0 && Rule->Port != port) {
        return FALSE;
    }
    if (Rule->AddressFamily != 0 &&
        (Rule->AddressFamily != Event->AddressFamily ||
         !RadoPrefixMatch(Event->RemoteAddress, Rule->Address, bytes, Rule->PrefixLength))) {
        return FALSE;
    }
    if (Rule->AppChars != 0 &&
        (Rule->AppChars != Event->AppChars ||
         RtlCompareMemory(Rule->AppPath, Event->AppPath, Rule->AppChars * sizeof(WCHAR)) !=
             Rule->AppChars * sizeof(WCHAR))) {
        return FALSE;
    }
    return TRUE;
}

/* Called with the settings lock held. */
static ULONG RadoDecide(_In_ const RADO_NET_EVENT *Event, _In_ BOOLEAN Loopback)
{
    ULONG i;

    if ((Net.ServicePid != 0 && Event->ProcessId == Net.ServicePid) || Loopback) {
        return RADO_NET_PERMIT;
    }
    if (Net.Isolated) {
        /* Keep the address lease and name lookups, or nothing can ever reconnect. */
        BOOLEAN dhcp = Event->Protocol == IPPROTO_UDP &&
                       (Event->RemotePort == 67 || Event->RemotePort == 547);
        BOOLEAN dns = Event->Direction == RADO_NET_OUTBOUND && Event->RemotePort == 53;
        return dhcp || dns ? RADO_NET_PERMIT : RADO_NET_BLOCK;
    }
    for (i = 0; i < Net.RuleCount; i++) {
        if (RadoRuleMatches(&Net.Rules[i], Event)) {
            return Net.Rules[i].Action;
        }
    }
    return RADO_NET_PERMIT;
}

static void RadoAle(_In_ const FWPS_INCOMING_VALUES0 *Values,
                    _In_ const FWPS_INCOMING_METADATA_VALUES0 *Meta,
                    _Inout_ FWPS_CLASSIFY_OUT0 *Out, _In_ const RADO_FIELDS *Fields,
                    _In_ ULONG Family, _In_ ULONG Direction)
{
    RADO_NET_EVENT *event;
    const FWP_VALUE0 *app;
    BOOLEAN loopback;
    BOOLEAN report;
    KIRQL irql;

    if (!(Out->rights & FWPS_RIGHT_ACTION_WRITE)) {
        return;
    }
    Out->actionType = FWP_ACTION_CONTINUE;
    if (Net.ServicePid == 0) {
        return;
    }
    event = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*event), RADO_TAG);
    if (event == NULL) {
        return;
    }
    event->Version = RADO_PROTOCOL_VERSION;
    event->Direction = Direction;
    event->AddressFamily = Family;
    event->Protocol = Values->incomingValue[Fields->Protocol].value.uint8;
    event->RemotePort = Values->incomingValue[Fields->RemotePort].value.uint16;
    event->LocalPort = Values->incomingValue[Fields->LocalPort].value.uint16;
    if (Family == 4) {
        UINT32 address = RtlUlongByteSwap(Values->incomingValue[Fields->Address].value.uint32);
        RtlCopyMemory(event->RemoteAddress, &address, sizeof(address));
    } else if (Values->incomingValue[Fields->Address].value.byteArray16 != NULL) {
        RtlCopyMemory(event->RemoteAddress,
                      Values->incomingValue[Fields->Address].value.byteArray16->byteArray16, 16);
    }
    if (FWPS_IS_METADATA_FIELD_PRESENT(Meta, FWPS_METADATA_FIELD_PROCESS_ID)) {
        event->ProcessId = (ULONG)Meta->processId;
    }
    app = &Values->incomingValue[Fields->App].value;
    if (app->type == FWP_BYTE_BLOB_TYPE && app->byteBlob != NULL) {
        ULONG chars = app->byteBlob->size / sizeof(WCHAR);
        const WCHAR *text = (const WCHAR *)app->byteBlob->data;
        while (chars > 0 && text[chars - 1] == L'\0') {
            chars--;
        }
        chars = min(chars, RADO_APP_CHARS);
        RtlCopyMemory(event->AppPath, text, chars * sizeof(WCHAR));
        event->AppChars = chars;
    }
    loopback = (Values->incomingValue[Fields->Flags].value.uint32 & FWP_CONDITION_FLAG_IS_LOOPBACK) != 0;

    irql = ExAcquireSpinLockShared(&Net.Lock);
    event->Action = RadoDecide(event, loopback);
    report = event->Action == RADO_NET_BLOCK || (Net.Flags & RADO_NET_ALLOW_REPORTS);
    ExReleaseSpinLockShared(&Net.Lock, irql);

    if (event->Action == RADO_NET_BLOCK) {
        Out->actionType = FWP_ACTION_BLOCK;
        Out->rights &= ~FWPS_RIGHT_ACTION_WRITE;
    }
    if (report) {
        RadoReport(event);
    }
    ExFreePoolWithTag(event, RADO_TAG);
}

#define RADO_ALE_CLASSIFY(name, layer, family, direction)                                       \
    static void NTAPI name(const FWPS_INCOMING_VALUES0 *values,                                 \
                           const FWPS_INCOMING_METADATA_VALUES0 *meta, void *data,              \
                           const void *context, const FWPS_FILTER2 *filter, UINT64 flow,        \
                           FWPS_CLASSIFY_OUT0 *out)                                             \
    {                                                                                           \
        static const RADO_FIELDS fields = RADO_ALE(layer);                                      \
        UNREFERENCED_PARAMETER(data);                                                           \
        UNREFERENCED_PARAMETER(context);                                                        \
        UNREFERENCED_PARAMETER(filter);                                                         \
        UNREFERENCED_PARAMETER(flow);                                                           \
        RadoAle(values, meta, out, &fields, family, direction);                                 \
    }

RADO_ALE_CLASSIFY(RadoConnect4, ALE_AUTH_CONNECT_V4, 4, RADO_NET_OUTBOUND)
RADO_ALE_CLASSIFY(RadoConnect6, ALE_AUTH_CONNECT_V6, 6, RADO_NET_OUTBOUND)
RADO_ALE_CLASSIFY(RadoAccept4, ALE_AUTH_RECV_ACCEPT_V4, 4, RADO_NET_INBOUND)
RADO_ALE_CLASSIFY(RadoAccept6, ALE_AUTH_RECV_ACCEPT_V6, 6, RADO_NET_INBOUND)

/*
 * The first bytes a program sends: a TLS ClientHello or an HTTP request names the
 * server. If the name is listed, the connection is dropped before it is used.
 */
static void NTAPI RadoStream(const FWPS_INCOMING_VALUES0 *values,
                             const FWPS_INCOMING_METADATA_VALUES0 *meta, void *data,
                             const void *context, const FWPS_FILTER2 *filter, UINT64 flow,
                             FWPS_CLASSIFY_OUT0 *out)
{
    FWPS_STREAM_CALLOUT_IO_PACKET0 *packet = data;
    UCHAR head[2] = {0};
    UCHAR *bytes;
    RADO_NET_EVENT *event;
    SIZE_T copied = 0;
    SIZE_T size;
    ULONG length;
    BOOLEAN listed = FALSE;
    KIRQL irql;

    UNREFERENCED_PARAMETER(meta);
    UNREFERENCED_PARAMETER(context);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flow);

    out->actionType = FWP_ACTION_CONTINUE;
    if (packet == NULL || packet->streamData == NULL || Net.DomainCount == 0 ||
        !(packet->streamData->flags & FWPS_STREAM_FLAG_SEND) ||
        packet->streamData->dataLength < sizeof(head)) {
        return;
    }
    packet->streamAction = FWPS_STREAM_ACTION_NONE;
    packet->countBytesEnforced = 0;

    /* Look at two bytes before paying for a copy. */
    FwpsCopyStreamDataToBuffer0(packet->streamData, head, sizeof(head), &copied);
    if (copied != sizeof(head) ||
        !((head[0] == 0x16 && head[1] == 0x03) || (head[0] >= 'A' && head[0] <= 'Z'))) {
        return;
    }
    size = min(packet->streamData->dataLength, RADO_PEEK);
    bytes = ExAllocatePool2(POOL_FLAG_NON_PAGED, size, RADO_TAG);
    if (bytes == NULL) {
        return;
    }
    event = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*event), RADO_TAG);
    if (event == NULL) {
        ExFreePoolWithTag(bytes, RADO_TAG);
        return;
    }
    FwpsCopyStreamDataToBuffer0(packet->streamData, bytes, size, &copied);
    length = RadoParseSni(bytes, (ULONG)copied, event->Host, RADO_HOST_CHARS);
    if (length == 0) {
        length = RadoParseHttpHost(bytes, (ULONG)copied, event->Host, RADO_HOST_CHARS);
    }

    if (length != 0) {
        irql = ExAcquireSpinLockShared(&Net.Lock);
        listed = Net.DomainCount != 0 &&
                 RadoDomainListed(event->Host, Net.Domains, Net.DomainIndex, Net.DomainCount) != 0;
        ExReleaseSpinLockShared(&Net.Lock, irql);
    }
    if (listed) {
        BOOLEAN v4 = values->layerId == FWPS_LAYER_STREAM_V4;
        event->Version = RADO_PROTOCOL_VERSION;
        event->Direction = RADO_NET_OUTBOUND;
        event->Action = RADO_NET_BLOCK;
        event->Protocol = IPPROTO_TCP;
        event->HostChars = length;
        event->AddressFamily = v4 ? 4 : 6;
        if (v4) {
            UINT32 address = RtlUlongByteSwap(
                values->incomingValue[FWPS_FIELD_STREAM_V4_IP_REMOTE_ADDRESS].value.uint32);
            RtlCopyMemory(event->RemoteAddress, &address, sizeof(address));
            event->RemotePort = values->incomingValue[FWPS_FIELD_STREAM_V4_IP_REMOTE_PORT].value.uint16;
            event->LocalPort = values->incomingValue[FWPS_FIELD_STREAM_V4_IP_LOCAL_PORT].value.uint16;
        } else {
            const FWP_VALUE0 *address =
                &values->incomingValue[FWPS_FIELD_STREAM_V6_IP_REMOTE_ADDRESS].value;
            if (address->byteArray16 != NULL) {
                RtlCopyMemory(event->RemoteAddress, address->byteArray16->byteArray16, 16);
            }
            event->RemotePort = values->incomingValue[FWPS_FIELD_STREAM_V6_IP_REMOTE_PORT].value.uint16;
            event->LocalPort = values->incomingValue[FWPS_FIELD_STREAM_V6_IP_LOCAL_PORT].value.uint16;
        }
        packet->streamAction = FWPS_STREAM_ACTION_DROP_CONNECTION;
        out->actionType = FWP_ACTION_NONE;
        RadoReport(event);
    }
    ExFreePoolWithTag(event, RADO_TAG);
    ExFreePoolWithTag(bytes, RADO_TAG);
}

static NTSTATUS NTAPI RadoNotifyFilter(FWPS_CALLOUT_NOTIFY_TYPE type, const GUID *key,
                                       FWPS_FILTER2 *filter)
{
    UNREFERENCED_PARAMETER(type);
    UNREFERENCED_PARAMETER(key);
    UNREFERENCED_PARAMETER(filter);
    return STATUS_SUCCESS;
}

typedef struct RADO_LAYER {
    const GUID *Callout;
    const GUID *Layer;
    FWPS_CALLOUT_CLASSIFY_FN2 Classify;
} RADO_LAYER;

static const RADO_LAYER RadoLayers[RADO_LAYERS] = {
    {&RADO_CONNECT_V4, &FWPM_LAYER_ALE_AUTH_CONNECT_V4, RadoConnect4},
    {&RADO_CONNECT_V6, &FWPM_LAYER_ALE_AUTH_CONNECT_V6, RadoConnect6},
    {&RADO_ACCEPT_V4, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, RadoAccept4},
    {&RADO_ACCEPT_V6, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, RadoAccept6},
    {&RADO_STREAM_V4, &FWPM_LAYER_STREAM_V4, RadoStream},
    {&RADO_STREAM_V6, &FWPM_LAYER_STREAM_V6, RadoStream},
};
#define RADO_ALE_LAYERS 4

static NTSTATUS RadoAddFilter(_In_ ULONG Index)
{
    FWPM_FILTER0 filter;

    RtlZeroMemory(&filter, sizeof(filter));
    filter.displayData.name = L"RADO";
    filter.layerKey = *RadoLayers[Index].Layer;
    filter.subLayerKey = RADO_SUBLAYER;
    filter.weight.type = FWP_EMPTY;
    filter.action.type = FWP_ACTION_CALLOUT_UNKNOWN;
    filter.action.calloutKey = *RadoLayers[Index].Callout;
    return FwpmFilterAdd0(Net.Engine, &filter, NULL, &Net.Filters[Index]);
}

static NTSTATUS RadoAddObjects(void)
{
    FWPM_SUBLAYER0 sublayer;
    NTSTATUS status;
    ULONG i;

    RtlZeroMemory(&sublayer, sizeof(sublayer));
    sublayer.subLayerKey = RADO_SUBLAYER;
    sublayer.displayData.name = L"RADO";
    sublayer.weight = 0x8000;
    status = FwpmSubLayerAdd0(Net.Engine, &sublayer, NULL);

    for (i = 0; i < RADO_LAYERS && NT_SUCCESS(status); i++) {
        FWPM_CALLOUT0 callout;
        RtlZeroMemory(&callout, sizeof(callout));
        callout.calloutKey = *RadoLayers[i].Callout;
        callout.displayData.name = L"RADO";
        callout.applicableLayer = *RadoLayers[i].Layer;
        status = FwpmCalloutAdd0(Net.Engine, &callout, NULL, NULL);
        if (NT_SUCCESS(status)) {
            status = RadoAddFilter(i);
        }
    }
    return status;
}

NTSTATUS RadoFilterStart(_In_ PDEVICE_OBJECT Device)
{
    FWPM_SESSION0 session;
    NTSTATUS status = STATUS_SUCCESS;
    ULONG i;

    for (i = 0; i < RADO_LAYERS && NT_SUCCESS(status); i++) {
        FWPS_CALLOUT2 callout;
        RtlZeroMemory(&callout, sizeof(callout));
        callout.calloutKey = *RadoLayers[i].Callout;
        callout.classifyFn = RadoLayers[i].Classify;
        callout.notifyFn = RadoNotifyFilter;
        status = FwpsCalloutRegister2(Device, &callout, &Net.Callouts[i]);
    }
    if (!NT_SUCCESS(status)) {
        return status;
    }

    /* Dynamic: closing the engine removes every object added through it. */
    RtlZeroMemory(&session, sizeof(session));
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    status = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &Net.Engine);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = FwpmTransactionBegin0(Net.Engine, 0);
    if (NT_SUCCESS(status)) {
        status = RadoAddObjects();
        if (NT_SUCCESS(status)) {
            status = FwpmTransactionCommit0(Net.Engine);
        } else {
            (void)FwpmTransactionAbort0(Net.Engine);
        }
    }
    return status;
}

NTSTATUS RadoReauthorize(void)
{
    NTSTATUS status = FwpmTransactionBegin0(Net.Engine, 0);
    ULONG i;

    if (!NT_SUCCESS(status)) {
        return status;
    }
    for (i = 0; i < RADO_ALE_LAYERS && NT_SUCCESS(status); i++) {
        status = FwpmFilterDeleteById0(Net.Engine, Net.Filters[i]);
        if (NT_SUCCESS(status)) {
            status = RadoAddFilter(i);
        }
    }
    if (NT_SUCCESS(status)) {
        return FwpmTransactionCommit0(Net.Engine);
    }
    (void)FwpmTransactionAbort0(Net.Engine);
    return status;
}

void RadoFilterStop(void)
{
    ULONG i;

    if (Net.Engine != NULL) {
        (void)FwpmEngineClose0(Net.Engine);
        Net.Engine = NULL;
    }
    for (i = 0; i < RADO_LAYERS; i++) {
        if (Net.Callouts[i] != 0) {
            (void)FwpsCalloutUnregisterById0(Net.Callouts[i]);
            Net.Callouts[i] = 0;
        }
    }
}
