/*
 * The early-launch policy: a small binary value in the ELAM registry hive listing the
 * boot drivers to refuse. Written by scripts/Set-ElamPolicy.ps1, read by rado_elam.
 *
 *   RADO_ELAM_HEADER, then `Count` RADO_ELAM_ENTRY records.
 */
#ifndef RADO_ELAM_POLICY_H
#define RADO_ELAM_POLICY_H

#define RADO_ELAM_MAGIC 0x45444152u /* "RADE" */
#define RADO_ELAM_VERSION 1u
#define RADO_ELAM_MAX_ENTRIES 800u /* the hive is limited to 64 KB */

#define RADO_ELAM_AUDIT 0u
#define RADO_ELAM_BLOCK 1u

#define RADO_ELAM_IMAGE_HASH 1u      /* the hash Code Integrity computed for the image */
#define RADO_ELAM_CERT_THUMBPRINT 2u /* the signer's certificate thumbprint */

typedef struct RADO_ELAM_HEADER {
    unsigned long Magic;
    unsigned long Version;
    unsigned long Mode;
    unsigned long Count;
} RADO_ELAM_HEADER;

typedef struct RADO_ELAM_ENTRY {
    unsigned long Type;
    unsigned long Length; /* bytes of Hash in use */
    unsigned char Hash[64];
} RADO_ELAM_ENTRY;

static __inline int RadoElamValid(const void *policy, unsigned long size)
{
    const RADO_ELAM_HEADER *header = (const RADO_ELAM_HEADER *)policy;
    if (policy == 0 || size < sizeof(RADO_ELAM_HEADER)) {
        return 0;
    }
    return header->Magic == RADO_ELAM_MAGIC && header->Version == RADO_ELAM_VERSION &&
           header->Count <= RADO_ELAM_MAX_ENTRIES &&
           size >= sizeof(RADO_ELAM_HEADER) + header->Count * sizeof(RADO_ELAM_ENTRY);
}

static __inline int RadoElamListed(const void *policy, unsigned long size, unsigned long type,
                                   const unsigned char *hash, unsigned long length)
{
    const RADO_ELAM_HEADER *header = (const RADO_ELAM_HEADER *)policy;
    const RADO_ELAM_ENTRY *entry = (const RADO_ELAM_ENTRY *)(header + 1);
    unsigned long i, j;

    if (!RadoElamValid(policy, size) || hash == 0 || length == 0 || length > 64) {
        return 0;
    }
    for (i = 0; i < header->Count; i++) {
        if (entry[i].Type != type || entry[i].Length != length) {
            continue;
        }
        for (j = 0; j < length && entry[i].Hash[j] == hash[j]; j++) {
        }
        if (j == length) {
            return 1;
        }
    }
    return 0;
}

#endif /* RADO_ELAM_POLICY_H */
