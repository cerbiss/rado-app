/*
 * Wire format between the RADO drivers and rado-svc.
 *
 * The Rust twin is crates/rado-svc/src/kernel/protocol.rs. A test there reads the
 * RADO_SIZE_* values below and fails if the two drift apart.
 */
#ifndef RADO_PROTOCOL_H
#define RADO_PROTOCOL_H

#define RADO_PROTOCOL_VERSION 1u

#define RADO_PORT_NAME L"\\RadoPort"
#define RADO_WFP_DEVICE L"\\Device\\RadoWfp"
#define RADO_WFP_LINK L"\\DosDevices\\RadoWfp"

#define RADO_PATH_CHARS 520u
#define RADO_EXTRA_CHARS 2048u
#define RADO_APP_CHARS 260u
#define RADO_HOST_CHARS 256u

#define RADO_MAX_PROTECTED_FOLDERS 64u
#define RADO_MAX_PROTECTED_PROCESSES 16u
#define RADO_MAX_RULES 256u
#define RADO_MAX_DOMAINS 4096u

#define RADO_SIZE_EVENT 5176
#define RADO_SIZE_REPLY 16
#define RADO_SIZE_POLICY 48
#define RADO_SIZE_COMMAND 1104
#define RADO_SIZE_STATS 64
#define RADO_SIZE_NET_RULE 564
#define RADO_SIZE_NET_EVENT 840

/* rado_fs -> service */
typedef enum RADO_EVENT_KIND {
    RadoEventFileExecute = 1,   /* a file is being opened for execution; verdict wanted */
    RadoEventFileModified = 2,  /* a runnable file was written and closed */
    RadoEventFilePreModify = 3, /* a protected document is about to change; reply when saved */
    RadoEventProcessCreate = 4, /* verdict wanted */
    RadoEventRemoteThread = 5,
    RadoEventDriverLoad = 6,
    RadoEventRegistryWrite = 7, /* verdict wanted */
    RadoEventHandleStripped = 8
} RADO_EVENT_KIND;

#define RADO_FLAG_REPLY_EXPECTED 0x00000001u
#define RADO_FLAG_FROM_KERNEL 0x00000002u
#define RADO_FLAG_TRUNCATED 0x00000004u
#define RADO_FLAG_REGISTRY_DELETE 0x00000008u
#define RADO_FLAG_REGISTRY_CREATE 0x00000010u

#define RADO_VERDICT_ALLOW 0u
#define RADO_VERDICT_BLOCK 1u

typedef struct RADO_EVENT {
    unsigned long Version;
    unsigned long Kind;
    unsigned long Flags;
    unsigned long ProcessId;
    unsigned long ParentProcessId;
    unsigned long TargetProcessId;
    unsigned long SessionId;
    unsigned long IntegrityRid;
    unsigned long PathChars;
    unsigned long ExtraChars;
    wchar_t Path[RADO_PATH_CHARS];
    wchar_t Extra[RADO_EXTRA_CHARS]; /* command line, or "value=data" */
} RADO_EVENT;

typedef struct RADO_REPLY {
    unsigned long Version;
    unsigned long Verdict;
    unsigned long CacheClean; /* the file may be remembered as clean until it changes */
    unsigned long Reserved;
} RADO_REPLY;

#define RADO_BLOCKLIST_OFF 0u
#define RADO_BLOCKLIST_AUDIT 1u
#define RADO_BLOCKLIST_BLOCK 2u

#define RADO_REGISTRY_OFF 0u
#define RADO_REGISTRY_MONITOR 1u
#define RADO_REGISTRY_BLOCK 2u

typedef struct RADO_POLICY {
    unsigned long Version;
    unsigned long TimeoutMs;
    unsigned long BlockExecutablesOnTimeout;
    unsigned long ScanOnExecute;
    unsigned long NotifyOnModify;
    unsigned long ShadowProtected;
    unsigned long ProcessGuard;
    unsigned long DriverBlocklist;
    unsigned long RegistryGuard;
    unsigned long SelfProtect;
    unsigned long CleanCache;
    unsigned long Reserved;
} RADO_POLICY;

/* service -> rado_fs */
typedef enum RADO_COMMAND_KIND {
    RadoCommandSetPolicy = 1,
    RadoCommandClearFolders = 2,
    RadoCommandAddFolder = 3, /* Path: NT device path of a protected folder */
    RadoCommandProtectProcess = 4,
    RadoCommandFlushCache = 5,
    RadoCommandGetStats = 6
} RADO_COMMAND_KIND;

#define RADO_PROTECT_FULL 1u /* the service and the sandbox */
#define RADO_PROTECT_UI 2u   /* terminate, suspend and injection only: the web view needs the rest */

typedef struct RADO_COMMAND {
    unsigned long Version;
    unsigned long Kind;
    unsigned long ProcessId;
    unsigned long ProtectLevel;
    RADO_POLICY Policy;
    wchar_t Path[RADO_PATH_CHARS];
} RADO_COMMAND;

typedef struct RADO_STATS {
    unsigned long long FilesChecked;
    unsigned long long Blocked;
    unsigned long long CacheHits;
    unsigned long long Timeouts;
    unsigned long long ProcessesChecked;
    unsigned long long RegistryChecks;
    unsigned long long HandlesStripped;
    unsigned long long Snapshots;
} RADO_STATS;

/* ------------------------------------------------------------------------- */
/* rado_wfp                                                                   */

#define RADO_NET_OUTBOUND 1u
#define RADO_NET_INBOUND 2u

#define RADO_NET_PERMIT 0u
#define RADO_NET_BLOCK 1u

typedef struct RADO_NET_RULE {
    unsigned long Direction;    /* RADO_NET_OUTBOUND | RADO_NET_INBOUND */
    unsigned long Action;
    unsigned long Protocol;     /* IPPROTO_*, 0 = any */
    unsigned long Port;         /* outbound: remote port; inbound: local port; 0 = any */
    unsigned long AddressFamily; /* 0 = any, 4, 6 */
    unsigned long PrefixLength;
    unsigned char Address[16];
    unsigned long AppChars;     /* 0 = any program */
    wchar_t AppPath[RADO_APP_CHARS]; /* lower-case NT device path */
} RADO_NET_RULE;

typedef struct RADO_NET_EVENT {
    unsigned long Version;
    unsigned long Direction;
    unsigned long Action;
    unsigned long Protocol;
    unsigned long ProcessId;
    unsigned long AddressFamily;
    unsigned long RemotePort;
    unsigned long LocalPort;
    unsigned char RemoteAddress[16];
    unsigned long AppChars;
    unsigned long HostChars;
    wchar_t AppPath[RADO_APP_CHARS];
    char Host[RADO_HOST_CHARS];
    unsigned long Dropped; /* events lost before this one because the queue was full */
    unsigned long Reserved;
} RADO_NET_EVENT;

#define RADO_NET_ALLOW_REPORTS 0x00000001u /* report permitted connections too */

typedef struct RADO_NET_STATE {
    unsigned long Version;
    unsigned long Isolated;
    unsigned long Flags;
    unsigned long Reserved;
} RADO_NET_STATE;

#define RADO_IOCTL_TYPE 0x8A1Du
#define RADO_IOCTL(code) ((RADO_IOCTL_TYPE << 16) | (0x3u << 14) | ((0x800u + (code)) << 2))
/* METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS */
#define RADO_IOCTL_SET_STATE RADO_IOCTL(0u)   /* RADO_NET_STATE */
#define RADO_IOCTL_SET_RULES RADO_IOCTL(1u)   /* RADO_NET_RULE[] (replaces all) */
#define RADO_IOCTL_SET_DOMAINS RADO_IOCTL(2u) /* NUL-separated lower-case names (replaces all) */
#define RADO_IOCTL_GET_EVENT RADO_IOCTL(3u)   /* pends until a RADO_NET_EVENT exists */

#ifndef RADO_NO_ASSERTS
#define RADO_ASSERT_SIZE(type, size) typedef char type##_size_check[(sizeof(type) == (size)) ? 1 : -1]
RADO_ASSERT_SIZE(RADO_EVENT, RADO_SIZE_EVENT);
RADO_ASSERT_SIZE(RADO_REPLY, RADO_SIZE_REPLY);
RADO_ASSERT_SIZE(RADO_POLICY, RADO_SIZE_POLICY);
RADO_ASSERT_SIZE(RADO_COMMAND, RADO_SIZE_COMMAND);
RADO_ASSERT_SIZE(RADO_STATS, RADO_SIZE_STATS);
RADO_ASSERT_SIZE(RADO_NET_RULE, RADO_SIZE_NET_RULE);
RADO_ASSERT_SIZE(RADO_NET_EVENT, RADO_SIZE_NET_EVENT);
#endif

#endif /* RADO_PROTOCOL_H */
