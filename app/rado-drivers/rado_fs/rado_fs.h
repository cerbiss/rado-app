/*
 * rado_fs: file-system minifilter plus the process, thread, image, registry and
 * handle callbacks. It decides nothing itself. It asks rado-svc and enforces the
 * answer; with no service connected, everything is allowed.
 */
#pragma once

#include <fltKernel.h>

#include "../include/rado_protocol.h"
#include "../include/rado_match.h"

#define RADO_TAG 'odaR'
#define RADO_ALTITUDE L"328765" /* antivirus range; a real one is assigned by Microsoft */

typedef struct RADO_STREAM_CONTEXT {
    volatile LONG Changes;     /* bumped by every modification */
    volatile LONG CleanChange; /* Changes as it was when judged clean, -1 = never */
    volatile LONG Generation;  /* cache generation at that moment */
    volatile LONG Written;     /* modified since last reported */
} RADO_STREAM_CONTEXT, *PRADO_STREAM_CONTEXT;

typedef struct RADO_GLOBALS {
    PFLT_FILTER Filter;
    PFLT_PORT ServerPort;
    PFLT_PORT ClientPort;
    PEPROCESS Service; /* referenced while connected; never asked about itself */
    HANDLE ServiceId;

    EX_PUSH_LOCK Lock; /* guards Policy and Folders */
    RADO_POLICY Policy;
    UNICODE_STRING Folders[RADO_MAX_PROTECTED_FOLDERS];
    ULONG FolderCount;

    volatile LONG Generation;
    volatile LONG Notifications; /* queued and not yet sent */
    RADO_STATS Stats;
} RADO_GLOBALS;

extern RADO_GLOBALS Rado;

#define RADO_COUNT_STAT(field) InterlockedIncrement64((volatile LONG64 *)&Rado.Stats.field)

/* comm.c */
NTSTATUS RadoPortStart(void);
void RadoPortStop(void);
void RadoSettingsClear(void);
void RadoPolicyGet(_Out_ RADO_POLICY *Policy);
BOOLEAN RadoActive(void);
BOOLEAN RadoCallerIsSystem(void);
_Ret_maybenull_ RADO_EVENT *RadoEventNew(_In_ ULONG Kind);
void RadoEventPath(_Inout_ RADO_EVENT *Event, _In_opt_ PCUNICODE_STRING Path);
void RadoEventExtra(_Inout_ RADO_EVENT *Event, _In_opt_ PCUNICODE_STRING Extra);
BOOLEAN RadoAsk(_Inout_ RADO_EVENT *Event, _In_ ULONG TimeoutMs, _Out_ RADO_REPLY *Reply);
/* Takes ownership of Event and sends it from a worker thread without waiting. */
void RadoNotify(_In_ RADO_EVENT *Event);

/* files.c */
extern const FLT_OPERATION_REGISTRATION RadoOperations[];
extern const FLT_CONTEXT_REGISTRATION RadoContexts[];

/* process.c */
NTSTATUS RadoProcessStart(void);
void RadoProcessStop(void);

/* registry.c */
NTSTATUS RadoRegistryStart(_In_ PDRIVER_OBJECT Driver);
void RadoRegistryStop(void);

/* protect.c */
NTSTATUS RadoProtectStart(void);
void RadoProtectStop(void);
NTSTATUS RadoProtectAdd(_In_ HANDLE ProcessId, _In_ ULONG Level);
void RadoProtectClear(void);
void RadoProtectForget(_In_ PEPROCESS Process);
