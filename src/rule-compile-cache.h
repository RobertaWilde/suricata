#ifndef SURICATA_RULE_COMPILE_CACHE_H
#define SURICATA_RULE_COMPILE_CACHE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RCC_DIGEST_LEN 32U
#define RCC_DIGEST_HEX_LEN 64U
#define RCC_ID_FIELDS 3U
#define RCC_ID_HEX_SIZE (RCC_DIGEST_HEX_LEN * RCC_ID_FIELDS + 1U)
#define RCC_TABLE_FILENAME "rule-compile-table.v1"
#define RCC_LOCK_FILENAME "cache.lock"
#define RCC_KEY_LOCK_DIRNAME "key-locks"
#define RCC_ARTIFACT_DIRNAME "artifacts"
#define RCC_DEFAULT_TTL_SECONDS 86400U
#define RCC_DEFAULT_MAX_ENTRIES 128U
#define RCC_KEY_FORMAT_VERSION 1U
#define RCC_MAX_NAME_LEN 128U

enum RccStatus {
    RCC_OK = 0,
    RCC_EINVAL = -1,
    RCC_ENOMEM = -2,
    RCC_EIO = -3,
    RCC_ECORRUPT = -4,
    RCC_ECOMPILE = -5,
    RCC_ELOCK = -6,
    RCC_ECOLLISION = -7,
};

enum RccOutcome {
    RCC_MISS = 0,
    RCC_HIT = 1,
    RCC_REBUILT = 2,
    RCC_WAIT_HIT = 3,
};

typedef struct RccDigest {
    uint8_t bytes[RCC_DIGEST_LEN];
} RccDigest;

/**
 * Complete cache identity.
 *
 * @key is the domain-separated hash of @content and @context.  Keeping the
 * component digests in the row allows a hash-bucket/fingerprint collision to
 * be detected instead of silently reusing another ruleset's artifact.
 */
typedef struct RccIdentity {
    uint8_t key[RCC_DIGEST_LEN];
    uint8_t content[RCC_DIGEST_LEN];
    uint8_t context[RCC_DIGEST_LEN];
} RccIdentity;

typedef struct RccOption {
    const char *name;
    const char *value;
} RccOption;

typedef struct RccRuleInput {
    const char *source;
    const uint8_t *data;
    size_t len;
} RccRuleInput;

/**
 * Version and option part of the cache key.  Engine version and compile-time
 * ABI changes must be supplied by the caller because the cached artifact is
 * produced by that engine.
 */
typedef struct RccCompileContext {
    uint32_t key_format_version;
    const char *engine_version;
    const char *ruleset_id;
    const char *ruleset_version;
    const RccOption *options;
    size_t options_count;
} RccCompileContext;

typedef struct RccKey {
    RccCompileContext context;
    const RccRuleInput *rules;
    size_t rules_count;
} RccKey;

typedef struct RccBuffer {
    uint8_t *data;
    size_t size;
} RccBuffer;

typedef struct RccTableEntry {
    RccIdentity identity;
    char artifact_name[RCC_MAX_NAME_LEN];
    uint8_t artifact_sha256[RCC_DIGEST_LEN];
    uint64_t artifact_size;
    uint64_t created_ns;
    uint64_t expires_ns;
    uint64_t ttl_ns;
    uint32_t collision_count;
    uint32_t flags;
} RccTableEntry;

typedef struct RccTable {
    RccTableEntry *entries;
    size_t count;
    size_t capacity;
} RccTable;

typedef struct RccCacheConfig {
    const char *cache_dir;
    uint64_t ttl_seconds;
    uint32_t max_entries;
} RccCacheConfig;

typedef struct RccCache RccCache;

typedef struct RccCacheStats {
    uint64_t opens;
    uint64_t hits;
    uint64_t wait_hits;
    uint64_t rebuilds;
    uint64_t expired;
    uint64_t corrupt_tables;
    uint64_t corrupt_artifacts;
    uint64_t collisions;
    uint64_t compile_failures;
    uint64_t published;
} RccCacheStats;

typedef struct RccBuildResult {
    enum RccOutcome outcome;
    RccIdentity identity;
    RccBuffer artifact;
    uint64_t created_ns;
    uint64_t expires_ns;
    uint64_t fingerprint_ns;
    uint32_t collision_count;
} RccBuildResult;

typedef int (*RccCompileCallback)(void *user_data, const RccKey *key, RccBuffer *artifact);
typedef uint64_t (*RccClockFn)(void);

/* SHA-256 is exposed so streaming rule loaders can fingerprint rules without
 * retaining an array of every rule string. */
typedef struct RccSha256 {
    uint32_t state[8];
    uint64_t bit_length;
    uint8_t buffer[64];
    size_t buffer_len;
} RccSha256;

void RccSha256Init(RccSha256 *ctx);
void RccSha256Update(RccSha256 *ctx, const void *data, size_t len);
void RccSha256Final(RccSha256 *ctx, uint8_t output[RCC_DIGEST_LEN]);
void RccSha256Buffer(const uint8_t *data, size_t len, uint8_t output[RCC_DIGEST_LEN]);

void RccDigestToHex(const uint8_t digest[RCC_DIGEST_LEN], char hex[RCC_DIGEST_HEX_LEN + 1]);
int RccDigestFromHex(const char *hex, uint8_t digest[RCC_DIGEST_LEN]);
void RccIdentityToHex(const RccIdentity *identity, char hex[RCC_ID_HEX_SIZE]);
int RccIdentityFromHex(const char *hex, RccIdentity *identity);
bool RccIdentityEqual(const RccIdentity *a, const RccIdentity *b);

void RccContentHasherInit(RccSha256 *hasher);
void RccContentHasherAddRule(RccSha256 *hasher, const char *source,
        const uint8_t *rule, size_t rule_len);
void RccContentHasherFinal(RccSha256 *hasher, uint8_t content[RCC_DIGEST_LEN]);
int RccContentFingerprintCompute(const RccRuleInput *rules, size_t rules_count,
        uint8_t content[RCC_DIGEST_LEN]);
int RccIdentityCompute(const RccCompileContext *context, const uint8_t content[RCC_DIGEST_LEN],
        RccIdentity *identity);
int RccRulesetIdentityCompute(const RccKey *key, RccIdentity *identity);

void RccBufferFree(RccBuffer *buffer);

void RccTableInit(RccTable *table);
void RccTableClear(RccTable *table);
const RccTableEntry *RccTableFind(const RccTable *table, const RccIdentity *identity);
const RccTableEntry *RccTableFindByKey(const RccTable *table, const uint8_t key[RCC_DIGEST_LEN]);
int RccTableUpsert(RccTable *table, const RccTableEntry *entry);
int RccTableRemove(RccTable *table, const RccIdentity *identity);
int RccTableLoad(RccTable *table, const char *path);
int RccTableSave(const RccTable *table, const char *path);

RccCache *RccCacheOpen(const RccCacheConfig *config);
void RccCacheClose(RccCache *cache);
void RccCacheSetClock(RccCache *cache, RccClockFn clock);
int RccCacheGetStats(RccCache *cache, RccCacheStats *stats);
int RccCacheGetOrBuild(RccCache *cache, const RccKey *key, RccCompileCallback compile,
        void *user_data, RccBuildResult *result);
int RccCacheLookup(RccCache *cache, const RccIdentity *identity, RccBuildResult *result);
int RccCachePublish(RccCache *cache, const RccIdentity *identity, const RccBuffer *artifact,
        uint64_t ttl_seconds, RccBuildResult *result);
int RccCacheInvalidate(RccCache *cache, const RccIdentity *identity);
int RccCachePrune(RccCache *cache);

#ifdef UNITTESTS
void RuleCompileCacheRegisterTests(void);
#endif

#ifdef __cplusplus
}
#endif

#endif /* SURICATA_RULE_COMPILE_CACHE_H */
