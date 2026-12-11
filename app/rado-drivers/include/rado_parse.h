/*
 * Parsers for bytes that come straight off the network: the server name in a TLS
 * ClientHello and the Host header of a plain HTTP request. Pure C, every read is
 * bounds checked, and the user-mode tests fuzz them.
 */
#ifndef RADO_PARSE_H
#define RADO_PARSE_H

static __inline unsigned long RadoHostChar(unsigned char c, char *out)
{
    if (c >= 'A' && c <= 'Z') {
        *out = (char)(c + 32);
        return 1;
    }
    if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_') {
        *out = (char)c;
        return 1;
    }
    return 0;
}

/* Copies a host name, lower case. Returns its length, or 0 if it is not one. */
static __inline unsigned long RadoCopyHost(const unsigned char *from, unsigned long n,
                                           char *to, unsigned long cap)
{
    unsigned long i;
    if (n == 0 || n >= cap) {
        return 0;
    }
    for (i = 0; i < n; i++) {
        if (!RadoHostChar(from[i], &to[i])) {
            return 0;
        }
    }
    if (to[n - 1] == '.') {
        n--;
    }
    to[n] = 0;
    return n;
}

#define RADO_BE16(p) (((unsigned long)(p)[0] << 8) | (unsigned long)(p)[1])

/*
 * The server_name of a ClientHello that begins at data[0]. Only the first segment is
 * looked at: a hello split before the extension is not seen.
 */
static __inline unsigned long RadoParseSni(const unsigned char *data, unsigned long n,
                                           char *host, unsigned long cap)
{
    unsigned long at, skip, end;

    /* record header (5), handshake header (4), version (2), random (32) */
    if (n < 43 || data[0] != 0x16 || data[1] != 0x03 || data[5] != 0x01) {
        return 0;
    }
    at = 43;

    if (at >= n) { /* session id */
        return 0;
    }
    skip = data[at];
    at += 1 + skip;

    if (at + 2 > n) { /* cipher suites */
        return 0;
    }
    skip = RADO_BE16(data + at);
    at += 2 + skip;

    if (at + 1 > n) { /* compression methods */
        return 0;
    }
    skip = data[at];
    at += 1 + skip;

    if (at + 2 > n) {
        return 0;
    }
    end = at + 2 + RADO_BE16(data + at);
    at += 2;
    if (end > n) {
        end = n;
    }

    while (at + 4 <= end) {
        unsigned long type = RADO_BE16(data + at);
        unsigned long size = RADO_BE16(data + at + 2);
        at += 4;
        if (type == 0) {
            /* list length (2), name type (1), name length (2), name */
            unsigned long length;
            if (at + 5 > end || data[at + 2] != 0) {
                return 0;
            }
            length = RADO_BE16(data + at + 3);
            if (length > end - at - 5) {
                return 0;
            }
            return RadoCopyHost(data + at + 5, length, host, cap);
        }
        if (size > end - at) {
            return 0;
        }
        at += size;
    }
    return 0;
}

static __inline unsigned long RadoParseHttpHost(const unsigned char *data, unsigned long n,
                                                char *host, unsigned long cap)
{
    static const char *const methods[] = {"GET ", "POST ", "HEAD ", "PUT ", "OPTIONS ", "DELETE ", "PATCH "};
    unsigned long m, i, at;
    int isHttp = 0;

    for (m = 0; m < 7 && !isHttp; m++) {
        for (i = 0; methods[m][i] != 0 && i < n && data[i] == (unsigned char)methods[m][i]; i++) {
        }
        isHttp = methods[m][i] == 0;
    }
    if (!isHttp) {
        return 0;
    }
    for (at = 0; at + 7 <= n; at++) {
        if (data[at] == '\r' && data[at + 1] == '\n') {
            if (at + 4 <= n && data[at + 2] == '\r' && data[at + 3] == '\n') {
                break; /* end of the headers */
            }
            if ((data[at + 2] | 32) == 'h' && (data[at + 3] | 32) == 'o' &&
                (data[at + 4] | 32) == 's' && (data[at + 5] | 32) == 't' && data[at + 6] == ':') {
                unsigned long from = at + 7, to;
                while (from < n && (data[from] == ' ' || data[from] == '\t')) {
                    from++;
                }
                to = from;
                while (to < n && data[to] != '\r' && data[to] != ':' && data[to] != ' ') {
                    to++;
                }
                /* A name cut off by the end of the segment is not a name. */
                if (to == n) {
                    return 0;
                }
                return RadoCopyHost(data + from, to - from, host, cap);
            }
        }
    }
    return 0;
}

/*
 * `blob` holds NUL-terminated lower-case names; `index` holds their offsets in
 * ascending name order.
 */
static __inline int RadoDomainCompare(const char *a, const char *b)
{
    while (*a != 0 && *a == *b) {
        a++;
        b++;
    }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

/* Is `host`, or a parent domain of it, on the list? */
static __inline int RadoDomainListed(const char *host, const char *blob,
                                     const unsigned long *index, unsigned long count)
{
    const char *name = host;
    for (;;) {
        unsigned long low = 0, high = count;
        while (low < high) {
            unsigned long middle = low + (high - low) / 2;
            int order = RadoDomainCompare(blob + index[middle], name);
            if (order == 0) {
                return 1;
            }
            if (order < 0) {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        while (*name != 0 && *name != '.') {
            name++;
        }
        if (*name == 0) {
            return 0;
        }
        name++;
    }
}

#endif /* RADO_PARSE_H */
