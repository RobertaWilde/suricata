#include "suricata-common.h"

#include "rule-compile-cache.h"
#include "util-unittest.h"

#include <dirent.h>
#include <fcntl.h>
#include <ftw.h>
#include <limits.h>
#include <pthread.h>
#include <time.h>
#include <unistd.h>

static const char RccTestArtifact[] = "suricata-rule-compile-cache-artifact-v1";
static uint64_t rcc_test_clock_ns;

static uint64_t RccTestClock(void)
{
    return rcc_test_clock_ns;
}

static int RccTestRemoveTreeCallback(const char *path, const struct stat *st, int type,
        struct FTW *ftw)
{
    (void)st;
    (void)type;
    (void)ftw;
    return remove(path);
}

static void RccTestRemoveTree(const char *path)
{
    (void)nftw(path, RccTestRemoveTreeCallback, 16, FTW_DEPTH | FTW_PHYS);
}

static char *RccTestMakeDirectory(void)
{
    char *directory = strdup("/tmp/suricata-rcc-test-XXXXXX");
    if (directory == NULL || mkdtemp(directory) == NULL) {
        free(directory);
        return NULL;
    }
    return directory;
}

static void RccTestMakeContext(RccCompileContext *context, const char *engine_version,
        const char *ruleset_version)
{
    static RccOption options[] = {
            {.name = "mpm-matcher", .value = "auto"},
            {.name = "profile", .value = "medium"},
    };
    memset(context, 0, sizeof(*context));
    context->key_format_version = RCC_KEY_FORMAT_VERSION;
    context->engine_version = engine_version;
    context->ruleset_id = "suricata-unit-ruleset";
    context->ruleset_version = ruleset_version;
    context->options = options;
    context->options_count = sizeof(options) / sizeof(options[0]);
}

typedef struct RccTestCompileState {
    int calls;
    int delay_ms;
} RccTestCompileState;

static int RccTestCompileCallback(void *user_data, const RccKey *key, RccBuffer *artifact)
{
    (void)key;
    RccTestCompileState *state = user_data;
    __sync_fetch_and_add(&state->calls, 1);
    if (state->delay_ms > 0)
        usleep((useconds_t)state->delay_ms * 1000U);

    size_t length = strlen(RccTestArtifact);
    uint8_t *data = malloc(length);
    if (data == NULL)
        return RCC_ENOMEM;
    memcpy(data, RccTestArtifact, length);
    artifact->data = data;
    artifact->size = length;
    return RCC_OK;
}

static int RuleCompileCacheFingerprintTest(void)
{
    char rule_a[] = "content:\"abc\"; sid:1; rev:1;";
    char rule_b[] = "content:\"abd\"; sid:1; rev:1;";
    RccRuleInput rules_a[] = {{.source = "rules/test.rules",
                              .data = (uint8_t *)rule_a,
                              .len = strlen(rule_a)}};
    RccRuleInput rules_b[] = {{.source = "rules/test.rules",
                              .data = (uint8_t *)rule_b,
                              .len = strlen(rule_b)}};

    RccCompileContext context;
    RccTestMakeContext(&context, "suricata-unit-engine", "ruleset-v1");
    RccKey key_a = {.context = context, .rules = rules_a, .rules_count = 1};
    RccKey key_repeat = {.context = context, .rules = rules_a, .rules_count = 1};
    RccKey key_b = {.context = context, .rules = rules_b, .rules_count = 1};

    RccIdentity identity_a;
    RccIdentity identity_repeat;
    RccIdentity identity_b;
    FAIL_IF(RccRulesetIdentityCompute(&key_a, &identity_a) != RCC_OK);
    FAIL_IF(RccRulesetIdentityCompute(&key_repeat, &identity_repeat) != RCC_OK);
    FAIL_IF(RccRulesetIdentityCompute(&key_b, &identity_b) != RCC_OK);
    FAIL_IF_NOT(RccIdentityEqual(&identity_a, &identity_repeat));
    FAIL_IF(RccIdentityEqual(&identity_a, &identity_b));

    RccCompileContext changed_version = context;
    changed_version.ruleset_version = "ruleset-v2";
    RccKey key_version = {.context = changed_version, .rules = rules_a, .rules_count = 1};
    RccIdentity identity_version;
    FAIL_IF(RccRulesetIdentityCompute(&key_version, &identity_version) != RCC_OK);
    FAIL_IF(RccIdentityEqual(&identity_a, &identity_version));

    static RccOption changed_options[] = {
            {.name = "mpm-matcher", .value = "hyperscan"},
            {.name = "profile", .value = "medium"},
    };
    RccCompileContext changed_options_context = context;
    changed_options_context.options = changed_options;
    RccKey key_options = {.context = changed_options_context, .rules = rules_a,
                           .rules_count = 1};
    RccIdentity identity_options;
    FAIL_IF(RccRulesetIdentityCompute(&key_options, &identity_options) != RCC_OK);
    FAIL_IF(RccIdentityEqual(&identity_a, &identity_options));

    PASS;
}

static int RuleCompileCacheFingerprintPerformanceTest(void)
{
    enum { RULE_COUNT = 100000, RULE_STRIDE = 128 };
    char *rule_blob = calloc((size_t)RULE_COUNT, RULE_STRIDE);
    RccRuleInput *rules = calloc((size_t)RULE_COUNT, sizeof(*rules));
    FAIL_IF_NULL(rule_blob);
    FAIL_IF_NULL(rules);

    const char *source = "rules/performance.rules";
    for (size_t i = 0; i < RULE_COUNT; i++) {
        int length = snprintf(rule_blob + i * RULE_STRIDE, RULE_STRIDE,
                "alert tcp any any -> any 80 (content:\"pattern-%06zu\"; sid:%u;)", i,
                (unsigned int)(100000U + i));
        FAIL_IF(length < 0 || length >= RULE_STRIDE);
        rules[i].source = source;
        rules[i].data = (uint8_t *)(rule_blob + i * RULE_STRIDE);
        rules[i].len = (size_t)length;
    }

    RccCompileContext context;
    RccTestMakeContext(&context, "suricata-performance", "performance-ruleset");
    RccKey key = {.context = context, .rules = rules, .rules_count = RULE_COUNT};
    RccIdentity identity;
    struct timespec start;
    struct timespec finish;
    clock_gettime(CLOCK_MONOTONIC, &start);
    FAIL_IF(RccRulesetIdentityCompute(&key, &identity) != RCC_OK);
    clock_gettime(CLOCK_MONOTONIC, &finish);
    double elapsed_ms = (double)(finish.tv_sec - start.tv_sec) * 1000.0 +
                       (double)(finish.tv_nsec - start.tv_nsec) / 1000000.0;
    printf("RuleCompileCache 100000-rule fingerprint: %.2f ms\n", elapsed_ms);
    FAIL_IF(elapsed_ms > 500.0);

    free(rules);
    free(rule_blob);
    PASS;
}

static int RuleCompileCacheSha256KnownAnswerTest(void)
{
    struct {
        const char *input;
        const char *expected;
    } vectors[] = {
            {"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
            {"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
            {"The quick brown fox jumps over the lazy dog",
             "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592"},
    };

    for (size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
        uint8_t digest[RCC_DIGEST_LEN];
        char hex[RCC_DIGEST_HEX_LEN + 1];
        RccSha256Buffer((const uint8_t *)vectors[i].input, strlen(vectors[i].input), digest);
        RccDigestToHex(digest, hex);
        FAIL_IF(strcmp(hex, vectors[i].expected) != 0);
    }
    PASS;
}

static int RuleCompileCacheHitTtlTest(void)
{
    char *directory = RccTestMakeDirectory();
    FAIL_IF_NULL(directory);
    RccCacheConfig config = {.cache_dir = directory, .ttl_seconds = 1, .max_entries = 16};
    RccCache *cache = RccCacheOpen(&config);
    FAIL_IF_NULL(cache);
    RccCacheSetClock(cache, RccTestClock);
    rcc_test_clock_ns = 1000000000000ULL;

    char rule[] = "alert udp any any -> any 53 (content:\"ttl-unit\"; sid:20;)";
    RccRuleInput rules[] = {{.source = "ttl.rules",
                             .data = (uint8_t *)rule,
                             .len = strlen(rule)}};
    RccCompileContext context;
    RccTestMakeContext(&context, "engine-ttl-unit", "ruleset-ttl");
    RccKey key = {.context = context, .rules = rules, .rules_count = 1};
    RccTestCompileState state = {.calls = 0, .delay_ms = 0};
    RccBuildResult result;

    FAIL_IF(RccCacheGetOrBuild(cache, &key, RccTestCompileCallback, &state, &result) != RCC_OK);
    FAIL_IF(result.outcome != RCC_REBUILT);
    FAIL_IF(state.calls != 1);
    FAIL_IF(result.artifact.size != strlen(RccTestArtifact));
    RccBufferFree(&result.artifact);

    FAIL_IF(RccCacheGetOrBuild(cache, &key, RccTestCompileCallback, &state, &result) != RCC_OK);
    FAIL_IF(result.outcome != RCC_HIT);
    FAIL_IF(state.calls != 1);
    RccBufferFree(&result.artifact);

    rcc_test_clock_ns += 2ULL * 1000000000ULL;
    FAIL_IF(RccCacheGetOrBuild(cache, &key, RccTestCompileCallback, &state, &result) != RCC_OK);
    FAIL_IF(result.outcome != RCC_REBUILT);
    FAIL_IF(state.calls != 2);
    RccBufferFree(&result.artifact);

    RccCacheClose(cache);
    RccTestRemoveTree(directory);
    free(directory);
    PASS;
}

static int RuleCompileCacheCorruptTableTest(void)
{
    char *directory = RccTestMakeDirectory();
    FAIL_IF_NULL(directory);
    RccCacheConfig config = {.cache_dir = directory, .ttl_seconds = 3600, .max_entries = 16};
    RccCache *cache = RccCacheOpen(&config);
    FAIL_IF_NULL(cache);

    char rule[] = "alert tcp any any -> any 443 (content:\"table-unit\"; sid:21;)";
    RccRuleInput rules[] = {{.source = "table.rules",
                             .data = (uint8_t *)rule,
                             .len = strlen(rule)}};
    RccCompileContext context;
    RccTestMakeContext(&context, "engine-table-unit", "ruleset-table");
    RccKey key = {.context = context, .rules = rules, .rules_count = 1};
    RccTestCompileState state = {.calls = 0, .delay_ms = 0};
    RccBuildResult result;
    FAIL_IF(RccCacheGetOrBuild(cache, &key, RccTestCompileCallback, &state, &result) != RCC_OK);
    RccBufferFree(&result.artifact);
    RccCacheClose(cache);

    char table_path[PATH_MAX];
    snprintf(table_path, sizeof(table_path), "%s/%s", directory, RCC_TABLE_FILENAME);
    FILE *table = fopen(table_path, "wb");
    FAIL_IF_NULL(table);
    fputs("corrupt unit test table\n", table);
    fclose(table);

    cache = RccCacheOpen(&config);
    FAIL_IF_NULL(cache);
    RccCacheStats stats;
    FAIL_IF(RccCacheGetStats(cache, &stats) != RCC_OK);
    FAIL_IF(stats.corrupt_tables == 0);

    state.calls = 0;
    FAIL_IF(RccCacheGetOrBuild(cache, &key, RccTestCompileCallback, &state, &result) != RCC_OK);
    FAIL_IF(result.outcome != RCC_REBUILT);
    FAIL_IF(state.calls != 1);
    RccBufferFree(&result.artifact);

    RccCacheClose(cache);
    RccTestRemoveTree(directory);
    free(directory);
    PASS;
}

static int RccTestCorruptFirstArtifact(const char *directory)
{
    char artifact_directory[PATH_MAX];
    snprintf(artifact_directory, sizeof(artifact_directory), "%s/%s", directory,
            RCC_ARTIFACT_DIRNAME);
    DIR *dir = opendir(artifact_directory);
    if (dir == NULL)
        return RCC_EIO;
    char artifact_path[PATH_MAX + 256];
    int rc = RCC_EIO;
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        size_t name_length = strlen(entry->d_name);
        if (name_length <= 4 || strcmp(entry->d_name + name_length - 4, ".rcc") != 0)
            continue;
        int written = snprintf(artifact_path, sizeof(artifact_path), "%s/%s",
                artifact_directory, entry->d_name);
        if (written < 0 || (size_t)written >= sizeof(artifact_path))
            break;
        FILE *artifact = fopen(artifact_path, "wb");
        if (artifact == NULL)
            break;
        fputs("damaged artifact", artifact);
        fclose(artifact);
        rc = RCC_OK;
        break;
    }
    closedir(dir);
    return rc;
}

static int RuleCompileCacheCorruptArtifactTest(void)
{
    char *directory = RccTestMakeDirectory();
    FAIL_IF_NULL(directory);
    RccCacheConfig config = {.cache_dir = directory, .ttl_seconds = 3600, .max_entries = 16};
    RccCache *cache = RccCacheOpen(&config);
    FAIL_IF_NULL(cache);

    char rule[] = "alert tcp any any -> any 22 (content:\"artifact-unit\"; sid:22;)";
    RccRuleInput rules[] = {{.source = "artifact.rules",
                             .data = (uint8_t *)rule,
                             .len = strlen(rule)}};
    RccCompileContext context;
    RccTestMakeContext(&context, "engine-artifact-unit", "ruleset-artifact");
    RccKey key = {.context = context, .rules = rules, .rules_count = 1};
    RccTestCompileState state = {.calls = 0, .delay_ms = 0};
    RccBuildResult result;
    FAIL_IF(RccCacheGetOrBuild(cache, &key, RccTestCompileCallback, &state, &result) != RCC_OK);
    RccIdentity identity = result.identity;
    RccBufferFree(&result.artifact);

    FAIL_IF(RccTestCorruptFirstArtifact(directory) != RCC_OK);
    RccBuildResult lookup;
    FAIL_IF(RccCacheLookup(cache, &identity, &lookup) != RCC_OK);
    FAIL_IF(lookup.outcome != RCC_MISS);
    RccCacheStats stats;
    FAIL_IF(RccCacheGetStats(cache, &stats) != RCC_OK);
    FAIL_IF(stats.corrupt_artifacts == 0);

    state.calls = 0;
    FAIL_IF(RccCacheGetOrBuild(cache, &key, RccTestCompileCallback, &state, &result) != RCC_OK);
    FAIL_IF(result.outcome != RCC_REBUILT);
    FAIL_IF(state.calls != 1);
    RccBufferFree(&result.artifact);

    RccCacheClose(cache);
    RccTestRemoveTree(directory);
    free(directory);
    PASS;
}

static int RuleCompileCacheCollisionTest(void)
{
    char *directory = RccTestMakeDirectory();
    FAIL_IF_NULL(directory);
    RccCacheConfig config = {.cache_dir = directory, .ttl_seconds = 60, .max_entries = 16};
    RccCache *cache = RccCacheOpen(&config);
    FAIL_IF_NULL(cache);

    RccIdentity identity_a;
    RccIdentity identity_b;
    memset(&identity_a, 0, sizeof(identity_a));
    memset(&identity_b, 0, sizeof(identity_b));
    memset(identity_a.key, 0x77, RCC_DIGEST_LEN);
    memset(identity_b.key, 0x77, RCC_DIGEST_LEN);
    memset(identity_a.content, 0x11, RCC_DIGEST_LEN);
    memset(identity_b.content, 0x22, RCC_DIGEST_LEN);
    memset(identity_a.context, 0x33, RCC_DIGEST_LEN);
    memset(identity_b.context, 0x44, RCC_DIGEST_LEN);

    uint8_t payload_a[] = "collision payload A";
    uint8_t payload_b[] = "collision payload B longer";
    RccBuffer buffer_a = {.data = payload_a, .size = sizeof(payload_a) - 1};
    RccBuffer buffer_b = {.data = payload_b, .size = sizeof(payload_b) - 1};
    RccBuildResult result_a;
    RccBuildResult result_b;
    FAIL_IF(RccCachePublish(cache, &identity_a, &buffer_a, 60, &result_a) != RCC_OK);
    FAIL_IF(RccCachePublish(cache, &identity_b, &buffer_b, 60, &result_b) != RCC_OK);
    FAIL_IF(result_b.collision_count == 0);

    RccBuildResult lookup_a;
    RccBuildResult lookup_b;
    FAIL_IF(RccCacheLookup(cache, &identity_a, &lookup_a) != RCC_OK);
    FAIL_IF(RccCacheLookup(cache, &identity_b, &lookup_b) != RCC_OK);
    FAIL_IF(lookup_a.outcome != RCC_HIT || lookup_b.outcome != RCC_HIT);
    FAIL_IF(lookup_a.artifact.size != sizeof(payload_a) - 1);
    FAIL_IF(lookup_b.artifact.size != sizeof(payload_b) - 1);
    FAIL_IF(memcmp(lookup_a.artifact.data, payload_a, sizeof(payload_a) - 1) != 0);
    FAIL_IF(memcmp(lookup_b.artifact.data, payload_b, sizeof(payload_b) - 1) != 0);

    RccBufferFree(&result_a.artifact);
    RccBufferFree(&result_b.artifact);
    RccBufferFree(&lookup_a.artifact);
    RccBufferFree(&lookup_b.artifact);
    RccCacheClose(cache);
    RccTestRemoveTree(directory);
    free(directory);
    PASS;
}

typedef struct RccConcurrentWorker {
    pthread_t thread;
    RccCache *cache;
    const RccKey *key;
    RccTestCompileState *state;
    pthread_barrier_t *barrier;
    RccBuildResult result;
    int rc;
} RccConcurrentWorker;

static void *RccConcurrentWorkerMain(void *argument)
{
    RccConcurrentWorker *worker = argument;
    int barrier_rc = pthread_barrier_wait(worker->barrier);
    if (barrier_rc != 0 && barrier_rc != PTHREAD_BARRIER_SERIAL_THREAD)
        worker->rc = RCC_EIO;
    else
        worker->rc = RccCacheGetOrBuild(worker->cache, worker->key, RccTestCompileCallback,
                worker->state, &worker->result);
    return NULL;
}

static int RuleCompileCacheConcurrentRebuildTest(void)
{
    enum { WORKER_COUNT = 8 };
    char *directory = RccTestMakeDirectory();
    FAIL_IF_NULL(directory);
    RccCacheConfig config = {.cache_dir = directory, .ttl_seconds = 3600, .max_entries = 16};
    RccCache *cache = RccCacheOpen(&config);
    FAIL_IF_NULL(cache);

    char rule[] = "alert tcp any any -> any 8081 (content:\"concurrent-unit\"; sid:23;)";
    RccRuleInput rules[] = {{.source = "concurrent.rules",
                             .data = (uint8_t *)rule,
                             .len = strlen(rule)}};
    RccCompileContext context;
    RccTestMakeContext(&context, "engine-concurrent-unit", "ruleset-concurrent");
    RccKey key = {.context = context, .rules = rules, .rules_count = 1};
    RccTestCompileState state = {.calls = 0, .delay_ms = 100};

    pthread_barrier_t barrier;
    FAIL_IF(pthread_barrier_init(&barrier, NULL, WORKER_COUNT + 1) != 0);
    RccConcurrentWorker workers[WORKER_COUNT];
    memset(workers, 0, sizeof(workers));
    for (size_t i = 0; i < WORKER_COUNT; i++) {
        workers[i].cache = cache;
        workers[i].key = &key;
        workers[i].state = &state;
        workers[i].barrier = &barrier;
        FAIL_IF(pthread_create(&workers[i].thread, NULL, RccConcurrentWorkerMain,
                        &workers[i]) != 0);
    }
    int barrier_rc = pthread_barrier_wait(&barrier);
    FAIL_IF(barrier_rc != 0 && barrier_rc != PTHREAD_BARRIER_SERIAL_THREAD);

    int rebuilt = 0;
    int waited = 0;
    for (size_t i = 0; i < WORKER_COUNT; i++) {
        pthread_join(workers[i].thread, NULL);
        FAIL_IF(workers[i].rc != RCC_OK);
        FAIL_IF(workers[i].result.artifact.size != strlen(RccTestArtifact));
        if (workers[i].result.outcome == RCC_REBUILT)
            rebuilt++;
        if (workers[i].result.outcome == RCC_WAIT_HIT)
            waited++;
        RccBufferFree(&workers[i].result.artifact);
    }
    pthread_barrier_destroy(&barrier);

    FAIL_IF(state.calls != 1);
    FAIL_IF(rebuilt != 1);
    FAIL_IF(waited != WORKER_COUNT - 1);

    RccCacheClose(cache);
    RccTestRemoveTree(directory);
    free(directory);
    PASS;
}

void RuleCompileCacheRegisterTests(void)
{
    UtRegisterTest("RuleCompileCacheFingerprint", RuleCompileCacheFingerprintTest);
    UtRegisterTest("RuleCompileCacheSha256KnownAnswer", RuleCompileCacheSha256KnownAnswerTest);
    UtRegisterTest("RuleCompileCacheFingerprintPerformance100k",
            RuleCompileCacheFingerprintPerformanceTest);
    UtRegisterTest("RuleCompileCacheHitTtl", RuleCompileCacheHitTtlTest);
    UtRegisterTest("RuleCompileCacheCorruptTable", RuleCompileCacheCorruptTableTest);
    UtRegisterTest("RuleCompileCacheCorruptArtifact", RuleCompileCacheCorruptArtifactTest);
    UtRegisterTest("RuleCompileCacheCollision", RuleCompileCacheCollisionTest);
    UtRegisterTest("RuleCompileCacheConcurrentRebuild",
            RuleCompileCacheConcurrentRebuildTest);
}
