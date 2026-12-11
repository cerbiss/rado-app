/*
 * rado_wfp: Windows Filtering Platform callouts. It applies the rules and the blocked
 * names the service gives it and reports what it stopped. With no service connected it
 * permits everything.
 */
#pragma once

#include <ntddk.h>
#pragma warning(push)
#pragma warning(disable : 4201) /* nameless unions in the NDIS and WFP headers */
#include <ndis.h>
#include <fwpsk.h>
#include <fwpmk.h>
#pragma warning(pop)

#include "../include/rado_protocol.h"
#include "../include/rado_match.h"
#include "../include/rado_parse.h"

#define RADO_TAG 'wdaR'
#define RADO_QUEUE 128
#define RADO_LAYERS 6

typedef struct RADO_NET {
    PDEVICE_OBJECT Device;
    HANDLE Engine;
    UINT32 Callouts[RADO_LAYERS];
    UINT64 Filters[RADO_LAYERS];

    EX_SPIN_LOCK Lock; /* guards the settings below; classify runs at DISPATCH_LEVEL */
    RADO_NET_RULE *Rules;
    ULONG RuleCount;
    char *Domains;
    ULONG *DomainIndex;
    ULONG DomainCount;
    ULONG Isolated;
    ULONG Flags;
    ULONG ServicePid;

    KSPIN_LOCK QueueLock;
    RADO_NET_EVENT *Queue;
    ULONG QueueHead;
    ULONG QueueCount;
    ULONG Dropped;

    IO_CSQ Waiting; /* pending RADO_IOCTL_GET_EVENT requests */
    LIST_ENTRY WaitingList;
    KSPIN_LOCK WaitingLock;
} RADO_NET;

extern RADO_NET Net;

NTSTATUS RadoFilterStart(_In_ PDEVICE_OBJECT Device);
void RadoFilterStop(void);
/* Re-adds the connection filters so that open connections are judged again. */
NTSTATUS RadoReauthorize(void);

void RadoReport(_In_ const RADO_NET_EVENT *Event);
