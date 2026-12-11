/*
 * Name matching shared by the drivers and the user-mode tests. Pure C: no kernel or
 * CRT calls, bounded by explicit lengths, safe at any IRQL.
 */
#ifndef RADO_MATCH_H
#define RADO_MATCH_H

static __inline wchar_t RadoLower(wchar_t c)
{
    return (c >= L'A' && c <= L'Z') ? (wchar_t)(c + 32) : c;
}

static __inline unsigned long RadoLength(const wchar_t *s)
{
    unsigned long n = 0;
    while (s[n] != 0) {
        n++;
    }
    return n;
}

/* `lower` must already be lower case in all of these. */
static __inline int RadoEqualsI(const wchar_t *s, unsigned long n, const wchar_t *lower)
{
    unsigned long i;
    for (i = 0; i < n; i++) {
        if (lower[i] == 0 || RadoLower(s[i]) != lower[i]) {
            return 0;
        }
    }
    return lower[n] == 0;
}

static __inline int RadoEndsWithI(const wchar_t *s, unsigned long n, const wchar_t *lower)
{
    unsigned long m = RadoLength(lower);
    unsigned long i;
    if (m > n) {
        return 0;
    }
    for (i = 0; i < m; i++) {
        if (RadoLower(s[n - m + i]) != lower[i]) {
            return 0;
        }
    }
    return 1;
}

static __inline int RadoContainsI(const wchar_t *s, unsigned long n, const wchar_t *lower)
{
    unsigned long m = RadoLength(lower);
    unsigned long at, i;
    if (m == 0 || m > n) {
        return 0;
    }
    for (at = 0; at + m <= n; at++) {
        for (i = 0; i < m && RadoLower(s[at + i]) == lower[i]; i++) {
        }
        if (i == m) {
            return 1;
        }
    }
    return 0;
}

static __inline int RadoExtensionIn(const wchar_t *path, unsigned long n,
                                    const wchar_t *const *list, unsigned long count)
{
    unsigned long i;
    for (i = 0; i < count; i++) {
        if (RadoEndsWithI(path, n, list[i])) {
            return 1;
        }
    }
    return 0;
}

#define RADO_COUNT(a) ((unsigned long)(sizeof(a) / sizeof((a)[0])))

static __inline int RadoIsExecutablePath(const wchar_t *path, unsigned long n)
{
    static const wchar_t *const list[] = {
        L".exe", L".dll", L".sys", L".scr", L".com", L".cpl", L".ocx", L".drv", L".msi",
    };
    return RadoExtensionIn(path, n, list, RADO_COUNT(list));
}

static __inline int RadoIsScriptPath(const wchar_t *path, unsigned long n)
{
    static const wchar_t *const list[] = {
        L".bat", L".cmd", L".ps1", L".psm1", L".vbs", L".vbe", L".js", L".jse", L".wsf",
        L".hta", L".lnk",
    };
    return RadoExtensionIn(path, n, list, RADO_COUNT(list));
}

static __inline int RadoIsDocumentPath(const wchar_t *path, unsigned long n)
{
    static const wchar_t *const list[] = {
        L".doc", L".docx", L".xls", L".xlsx", L".ppt", L".pptx", L".odt", L".ods", L".odp",
        L".pdf", L".rtf", L".txt", L".csv", L".md",  L".jpg", L".jpeg", L".png", L".gif",
        L".bmp", L".tif",  L".tiff", L".heic", L".raw", L".psd", L".mp3", L".mp4", L".mov",
        L".avi", L".zip",  L".7z",  L".rar",  L".kdbx", L".sql", L".db",  L".pst", L".key",
    };
    return RadoExtensionIn(path, n, list, RADO_COUNT(list));
}

static __inline int RadoIsScriptHost(const wchar_t *image, unsigned long n)
{
    static const wchar_t *const list[] = {
        L"\\cmd.exe",       L"\\powershell.exe", L"\\pwsh.exe",     L"\\wscript.exe",
        L"\\cscript.exe",   L"\\mshta.exe",      L"\\python.exe",   L"\\pythonw.exe",
        L"\\node.exe",      L"\\rundll32.exe",   L"\\regsvr32.exe", L"\\wmic.exe",
        L"\\certutil.exe",  L"\\bitsadmin.exe",  L"\\msbuild.exe",
    };
    return RadoExtensionIn(image, n, list, RADO_COUNT(list));
}

/* Places a normal user can write to, where unsigned programs deserve a question. */
static __inline int RadoIsWritableLocation(const wchar_t *image, unsigned long n)
{
    return RadoContainsI(image, n, L"\\appdata\\") || RadoContainsI(image, n, L"\\temp\\") ||
           RadoContainsI(image, n, L"\\downloads\\") || RadoContainsI(image, n, L"\\desktop\\") ||
           RadoContainsI(image, n, L"\\users\\public\\") ||
           RadoContainsI(image, n, L"\\$recycle.bin\\");
}

/*
 * Is this registry change one that makes something start by itself, or switches a
 * defence off? `value` is NULL for key creation and deletion.
 */
static __inline int RadoIsPersistence(const wchar_t *key, unsigned long keyChars,
                                      const wchar_t *value, unsigned long valueChars)
{
    if (RadoContainsI(key, keyChars, L"\\software\\")) {
        if (RadoEndsWithI(key, keyChars, L"\\currentversion\\run") ||
            RadoEndsWithI(key, keyChars, L"\\currentversion\\runonce") ||
            RadoContainsI(key, keyChars, L"\\currentversion\\image file execution options\\") ||
            RadoContainsI(key, keyChars, L"\\microsoft\\amsi\\providers") ||
            RadoContainsI(key, keyChars, L"\\currentversion\\schedule\\taskcache\\tasks\\")) {
            return 1;
        }
        if (RadoEndsWithI(key, keyChars, L"\\windows nt\\currentversion\\winlogon")) {
            return value != 0 && (RadoEqualsI(value, valueChars, L"shell") ||
                                  RadoEqualsI(value, valueChars, L"userinit"));
        }
        if (RadoEndsWithI(key, keyChars, L"\\windows nt\\currentversion\\windows")) {
            return value != 0 && (RadoEqualsI(value, valueChars, L"appinit_dlls") ||
                                  RadoEqualsI(value, valueChars, L"load") ||
                                  RadoEqualsI(value, valueChars, L"run"));
        }
        return 0;
    }
    if (RadoContainsI(key, keyChars, L"\\system\\") && RadoContainsI(key, keyChars, L"\\services\\")) {
        if (value == 0) {
            return 1;
        }
        return RadoEqualsI(value, valueChars, L"imagepath") ||
               RadoEqualsI(value, valueChars, L"servicedll") ||
               RadoEqualsI(value, valueChars, L"failurecommand");
    }
    return 0;
}

/* Does `address` share its first `bits` bits with `rule`? Both are `bytes` long. */
static __inline int RadoPrefixMatch(const unsigned char *address, const unsigned char *rule,
                                    unsigned long bytes, unsigned long bits)
{
    unsigned long i;
    if (bits > bytes * 8) {
        return 0;
    }
    for (i = 0; i < bits / 8; i++) {
        if (address[i] != rule[i]) {
            return 0;
        }
    }
    if (bits % 8 != 0) {
        unsigned char mask = (unsigned char)(0xFF << (8 - bits % 8));
        if ((address[i] & mask) != (rule[i] & mask)) {
            return 0;
        }
    }
    return 1;
}

#endif /* RADO_MATCH_H */
