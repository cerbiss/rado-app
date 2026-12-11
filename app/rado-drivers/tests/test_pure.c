/*
 * User-mode tests for the code the drivers share with nothing but the C language:
 * matching, network parsers, the early-launch policy and the wire sizes.
 * Run with scripts/Test-Pure.ps1, which builds this with AddressSanitizer.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "rado_protocol.h"
#include "rado_match.h"
#include "rado_parse.h"
#include "rado_elam_policy.h"

static int failures;
static int checks;

#define CHECK(x)                                                  \
    do {                                                          \
        checks++;                                                 \
        if (!(x)) {                                               \
            failures++;                                           \
            printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #x);   \
        }                                                         \
    } while (0)

#define W(s) (s), (unsigned long)wcslen(s)

static void matching(void)
{
    CHECK(RadoIsExecutablePath(W(L"C:\\a\\Setup.EXE")));
    CHECK(RadoIsExecutablePath(W(L"\\Device\\HarddiskVolume3\\x.sys")));
    CHECK(!RadoIsExecutablePath(W(L"C:\\a\\notes.txt")));
    CHECK(!RadoIsExecutablePath(W(L"exe")));
    CHECK(RadoIsScriptPath(W(L"C:\\a\\run.Ps1")));
    CHECK(RadoIsDocumentPath(W(L"C:\\Users\\a\\Documents\\tax.xlsx")));
    CHECK(RadoIsScriptHost(W(L"\\Device\\HarddiskVolume3\\Windows\\System32\\CMD.exe")));
    CHECK(!RadoIsScriptHost(W(L"C:\\tools\\notcmd.exe")));
    CHECK(RadoIsWritableLocation(W(L"C:\\Users\\a\\AppData\\Local\\Temp\\x.exe")));
    CHECK(!RadoIsWritableLocation(W(L"C:\\Program Files\\App\\x.exe")));
}

static void persistence(void)
{
    const wchar_t *run = L"\\REGISTRY\\USER\\S-1-5-21-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    const wchar_t *winlogon = L"\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon";
    const wchar_t *service = L"\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Services\\evil";
    const wchar_t *ifeo = L"\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\sethc.exe";
    const wchar_t *other = L"\\REGISTRY\\MACHINE\\SOFTWARE\\Vendor\\App";

    CHECK(RadoIsPersistence(W(run), W(L"updater")));
    CHECK(RadoIsPersistence(W(run), 0, 0));
    CHECK(RadoIsPersistence(W(winlogon), W(L"Shell")));
    CHECK(!RadoIsPersistence(W(winlogon), W(L"LastUsedUsername")));
    CHECK(!RadoIsPersistence(W(winlogon), 0, 0));
    CHECK(RadoIsPersistence(W(service), W(L"ImagePath")));
    CHECK(!RadoIsPersistence(W(service), W(L"Start")));
    CHECK(RadoIsPersistence(W(service), 0, 0));
    CHECK(RadoIsPersistence(W(ifeo), W(L"Debugger")));
    CHECK(!RadoIsPersistence(W(other), W(L"Run")));
}

static void prefixes(void)
{
    const unsigned char a[4] = {192, 168, 1, 77};
    const unsigned char net[4] = {192, 168, 1, 0};
    const unsigned char other[4] = {192, 168, 2, 0};
    CHECK(RadoPrefixMatch(a, net, 4, 24));
    CHECK(!RadoPrefixMatch(a, other, 4, 24));
    CHECK(RadoPrefixMatch(a, other, 4, 16));
    CHECK(RadoPrefixMatch(a, other, 4, 22));
    CHECK(RadoPrefixMatch(a, other, 4, 0));
    CHECK(!RadoPrefixMatch(a, net, 4, 33));
}

/* A real, minimal ClientHello carrying `name`. */
static unsigned long hello(unsigned char *out, const char *name)
{
    unsigned long n = (unsigned long)strlen(name), at = 0, body;
    unsigned long extensions = 4 + 3 + 4 + (5 + n); /* one other extension, then SNI */
    out[at++] = 0x16; out[at++] = 3; out[at++] = 1;
    at += 2; /* record length, below */
    out[at++] = 1; out[at++] = 0; at += 2;
    out[at++] = 3; out[at++] = 3;
    memset(out + at, 7, 32); at += 32;
    out[at++] = 0;                                         /* session id */
    out[at++] = 0; out[at++] = 2; out[at++] = 0x13; out[at++] = 1; /* ciphers */
    out[at++] = 1; out[at++] = 0;                          /* compression */
    out[at++] = (unsigned char)(extensions >> 8); out[at++] = (unsigned char)extensions;
    out[at++] = 0; out[at++] = 23; out[at++] = 0; out[at++] = 3; out[at++] = 0; out[at++] = 0; out[at++] = 0;
    out[at++] = 0; out[at++] = 0;
    out[at++] = (unsigned char)((5 + n) >> 8); out[at++] = (unsigned char)(5 + n);
    out[at++] = (unsigned char)((3 + n) >> 8); out[at++] = (unsigned char)(3 + n);
    out[at++] = 0;
    out[at++] = (unsigned char)(n >> 8); out[at++] = (unsigned char)n;
    memcpy(out + at, name, n); at += n;
    body = at - 5;
    out[3] = (unsigned char)(body >> 8); out[4] = (unsigned char)body;
    out[7] = (unsigned char)((body - 4) >> 8); out[8] = (unsigned char)(body - 4);
    return at;
}

static void parsers(void)
{
    unsigned char packet[1024];
    char host[RADO_HOST_CHARS];
    unsigned long n = hello(packet, "Login.Example.COM");
    const char *request = "GET /a HTTP/1.1\r\nAccept: */*\r\nhost: Bad.Example:8080\r\n\r\n";
    unsigned long i, round;

    CHECK(RadoParseSni(packet, n, host, sizeof(host)) == 17);
    CHECK(strcmp(host, "login.example.com") == 0);
    CHECK(RadoParseSni(packet, n, host, 8) == 0);

    CHECK(RadoParseHttpHost((const unsigned char *)request, (unsigned long)strlen(request), host, sizeof(host)) == 11);
    CHECK(strcmp(host, "bad.example") == 0);
    CHECK(RadoParseHttpHost((const unsigned char *)"NOPE x\r\nHost: a.b\r\n", 18, host, sizeof(host)) == 0);
    CHECK(RadoParseHttpHost((const unsigned char *)"GET / HTTP/1.1\r\nHost: cut", 25, host, sizeof(host)) == 0);

    /* Every truncation, on an exact-size heap block so any over-read is caught. */
    for (i = 0; i <= n; i++) {
        unsigned char *copy = (unsigned char *)malloc(i ? i : 1);
        memcpy(copy, packet, i);
        (void)RadoParseSni(copy, i, host, sizeof(host));
        (void)RadoParseHttpHost(copy, i, host, sizeof(host));
        free(copy);
    }
    /* And random damage. */
    srand(1);
    for (round = 0; round < 200000; round++) {
        unsigned long size = 1 + (unsigned long)rand() % n;
        unsigned char *copy = (unsigned char *)malloc(size);
        int flips = 1 + rand() % 8;
        memcpy(copy, packet, size);
        while (flips--) {
            copy[(unsigned long)rand() % size] = (unsigned char)rand();
        }
        (void)RadoParseSni(copy, size, host, sizeof(host));
        free(copy);
    }
    for (round = 0; round < 200000; round++) {
        static const char alphabet[] = "GET \r\nHost: a.-";
        unsigned long size = 1 + (unsigned long)rand() % 96;
        unsigned char *copy = (unsigned char *)malloc(size);
        for (i = 0; i < size; i++) {
            copy[i] = (unsigned char)alphabet[rand() % (int)(sizeof(alphabet) - 1)];
        }
        if (size > 4) {
            memcpy(copy, "GET ", 4);
        }
        (void)RadoParseHttpHost(copy, size, host, sizeof(host));
        free(copy);
    }
}

static void domains(void)
{
    static const char blob[] = "bad.example\0evil.test\0tracker.net";
    static const unsigned long index[] = {0, 12, 22};
    CHECK(RadoDomainListed("bad.example", blob, index, 3));
    CHECK(RadoDomainListed("a.b.evil.test", blob, index, 3));
    CHECK(RadoDomainListed("tracker.net", blob, index, 3));
    CHECK(!RadoDomainListed("notbad.example", blob, index, 3));
    CHECK(!RadoDomainListed("example", blob, index, 3));
    CHECK(!RadoDomainListed("bad.example.com", blob, index, 3));
    CHECK(!RadoDomainListed("bad.example", blob, index, 0));
}

static void elam(void)
{
    struct {
        RADO_ELAM_HEADER header;
        RADO_ELAM_ENTRY entry[2];
    } policy;
    unsigned char hash[32];

    memset(&policy, 0, sizeof(policy));
    memset(hash, 0xAB, sizeof(hash));
    policy.header.Magic = RADO_ELAM_MAGIC;
    policy.header.Version = RADO_ELAM_VERSION;
    policy.header.Count = 2;
    policy.entry[1].Type = RADO_ELAM_IMAGE_HASH;
    policy.entry[1].Length = 32;
    memcpy(policy.entry[1].Hash, hash, 32);

    CHECK(RadoElamValid(&policy, sizeof(policy)));
    CHECK(!RadoElamValid(&policy, sizeof(policy) - 1));
    CHECK(RadoElamListed(&policy, sizeof(policy), RADO_ELAM_IMAGE_HASH, hash, 32));
    CHECK(!RadoElamListed(&policy, sizeof(policy), RADO_ELAM_CERT_THUMBPRINT, hash, 32));
    CHECK(!RadoElamListed(&policy, sizeof(policy), RADO_ELAM_IMAGE_HASH, hash, 20));
    policy.header.Count = 100000;
    CHECK(!RadoElamValid(&policy, sizeof(policy)));
    CHECK(!RadoElamValid(0, 0));
}

int main(void)
{
    matching();
    persistence();
    prefixes();
    parsers();
    domains();
    elam();
    printf("%d checks, %d failed\n", checks, failures);
    return failures != 0;
}
