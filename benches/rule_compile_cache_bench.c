#define _GNU_SOURCE

#include "../src/rule-compile-cache.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(condition)                                                                          \
    do {                                                                                         \
        if (!(condition)) {                                                                      \
            fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, #condition);      \
            return 1;                                                                            \
        }                                                                                        \
    } while (0)

#define CHECK_RC(rc) CHECK((rc) == RCC_OK)

static const char *const kArtifact = "compiled-rule-artifact-v1";
static uint64_t g_fake_now_ns;

static uint64_t FakeClockNs(void)
{
    return g_fake_now_ns;
}

static char *MakeTempDirectory(void)
{
    char *template = strdup("/tmp/rcc-bench-XXXXXX");
    if (template == NULL || mkdtemp(template) == NULL) {
        fprintf(stderr, "mkdtemp failed: %s\n", strerror(errno));
        free(template);
        return NULL;
    }
    return template;
}

static void RemoveDirectoryRecursive(const char *path)
{
    char command[PATH_MAX * 2];
    snprintf(command, sizeof(command), "rm -rf '%s'", path);
    int rc = system(command);
    (void)rc;
}

static void MakeContext(RccCompileContext *context, const char *engine_version,
        const char *ruleset_version)
{
    static RccOption options[] = {
        {.name = "mpm-matcher", .value = "auto"},
        {.name = "profile", .value = "medium"},
        {.name = "sgh-mpm-context", .value = "auto"},
    };
    memset(context, 0, sizeof(*context));
    context->key_format_version = RCC_KEY_FORMAT_VERSION;
    context->engine_version = engine_version;
    context->ruleset_id = "bench-ruleset";
    context->ruleset_version = ruleset_version;
    context->options = options;
    context->options_count = sizeof(options) / sizeof(options[0]);
}

typedef struct CompileState {
    int calls;
    const char *payload;
    size_t payload_len;
    int delay_ms;
} CompileState;

static int TestCompileCallback(void *user_data, const RccKey *key, RccBuffer *artifact)
{
    (void)key;
    CompileState *state = user_data;
    __sync_fetch_and_add(&state->calls, 1);
    if (state->delay_ms > 0)
        usleep((useconds_t)state->delay_ms * 1000U);
    uint8_t *data = malloc(state->payload_len);
    if (data == NULL)
        return RCC_ENOMEM;
    memcpy(data, state->payload, state->payload_len);
    artifact->data = data;
    artifact->size = state->payload_len;
    return RCC_OK;
}

static int TestFingerprintKeysAndContentChange(void)
{
    char rule_text[] = "alert tcp any any -> any 80 (msg:\"sid rule\"; content:\"abc\"; sid:1;)";
    char changed_rule_text[] =
            "alert tcp any any -> any 80 (msg:\"sid rule\"; content:\"abd\"; sid:1;)";
    RccRuleInput rules[] = {{.source = "rules/bench.rules",
                             .data = (uint8_t *)rule_text,
                             .len = strlen(rule_text)}};
    RccRuleInput changed_rules[] = {{.source = "rules/bench.rules",
                                     .data = (uint8_t *)changed_rule_text,
                                     .len = strlen(changed_rule_text)}};

    RccCompileContext context;
    MakeContext(&context, "suricata-test-1", "version-1");
    RccKey key = {.context = context, .rules = rules, .rules_count = 1};
    RccKey changed_key = {.context = context, .rules = changed_rules, .rules_count = 1};

    RccIdentity identity;
    RccIdentity changed_identity;
    RccIdentity repeated;
    CHECK_RC(RccRulesetIdentityCompute(&key, &identity));
    CHECK_RC(RccRulesetIdentityCompute(&key, &repeated));
    CHECK_RC(RccRulesetIdentityCompute(&changed_key, &changed_identity));
    CHECK(RccIdentityEqual(&identity, &repeated));
    CHECK(!RccIdentityEqual(&identity, &changed_identity));

    uint8_t content_a[RCC_DIGEST_LEN];
    uint8_t content_b[RCC_DIGEST_LEN];
    CHECK_RC(RccContentFingerprintCompute(rules, 1, content_a));
    CHECK_RC(RccContentFingerprintCompute(changed_rules, 1, content_b));
    CHECK(memcmp(content_a, content_b, sizeof(content_a)) != 0);

    RccCompileContext other_engine = context;
    other_engine.engine_version = "suricata-test-2";
    RccKey other_engine_key = {.context = other_engine, .rules = rules, .rules_count = 1};
    RccIdentity other_engine_identity;
    CHECK_RC(RccRulesetIdentityCompute(&other_engine_key, &other_engine_identity));
    CHECK(!RccIdentityEqual(&identity, &other_engine_identity));

    RccCompileContext other_version = context;
    other_version.ruleset_version = "version-2";
    RccKey other_version_key = {.context = other_version, .rules = rules, .rules_count = 1};
    RccIdentity other_version_identity;
    CHECK_RC(RccRulesetIdentityCompute(&other_version_key, &other_version_identity));
    CHECK(!RccIdentityEqual(&identity, &other_version_identity));

    static RccOption changed_options[] = {
            {.name = "mpm-matcher", .value = "hs"},
            {.name = "profile", .value = "medium"},
            {.name = "sgh-mpm-context", .value = "auto"},
    };
    RccCompileContext other_options = context;
    other_options.options = changed_options;
    RccKey other_options_key = {.context = other_options, .rules = rules, .rules_count = 1};
    RccIdentity other_options_identity;
    CHECK_RC(RccRulesetIdentityCompute(&other_options_key, &other_options_identity));
    CHECK(!RccIdentityEqual(&identity, &other_options_identity));

    printf("PASS fingerprint key/version/options/content change\n");
    return 0;
}

static int TestFingerprintPerformance100k(void)
{
    enum { RULE_COUNT = 100000, RULE_STRIDE = 160 };
    char *rule_blob = calloc((size_t)RULE_COUNT, RULE_STRIDE);
    RccRuleInput *rules = calloc((size_t)RULE_COUNT, sizeof(*rules));
    CHECK(rule_blob != NULL && rules != NULL);
    const char *source = "rules/perf-100k.rules";

    for (size_t i = 0; i < RULE_COUNT; i++) {
        int length = snprintf(rule_blob + i * RULE_STRIDE, RULE_STRIDE,
                "alert tcp any any -> any 80 (msg:\"perf rule %06zu\"; "
                "content:\"pattern-%06zu\"; sid:%u; rev:1;)",
                i, i, (unsigned int)(100000U + i));
        CHECK(length > 0 && length < RULE_STRIDE);
        rules[i].source = source;
        rules[i].data = (uint8_t *)(rule_blob + i * RULE_STRIDE);
        rules[i].len = (size_t)length;
    }

    RccCompileContext context;
    MakeContext(&context, "suricata-perf", "perf-ruleset");
    RccKey key = {.context = context, .rules = rules, .rules_count = RULE_COUNT};
    RccIdentity identity;

    struct timespec start;
    struct timespec finish;
    clock_gettime(CLOCK_MONOTONIC, &start);
    CHECK_RC(RccRulesetIdentityCompute(&key, &identity));
    clock_gettime(CLOCK_MONOTONIC, &finish);
    double elapsed_ms = (double)(finish.tv_sec - start.tv_sec) * 1000.0 +
                       (double)(finish.tv_nsec - start.tv_nsec) / 1000000.0;
    printf("INFO 100000-rule fingerprint: %.2f ms (limit 500 ms)\n", elapsed_ms);
    CHECK(elapsed_ms <= 500.0);

    rule_blob[rules[50000].len + 50000U * RULE_STRIDE - 1] ^= 0x01;
    RccIdentity changed;
    CHECK_RC(RccRulesetIdentityCompute(&key, &changed));
    CHECK(!RccIdentityEqual(&identity, &changed));

    free(rules);
    free(rule_blob);
    printf("PASS 100k fingerprint performance and one-byte sensitivity\n");
    return 0;
}

static int TestCacheHitAndPersistence(void)
{
    char *directory = MakeTempDirectory();
    CHECK(directory != NULL);
    RccCacheConfig config = {.cache_dir = directory, .ttl_seconds = 86400, .max_entries = 32};
    RccCache *cache = RccCacheOpen(&config);
    CHECK(cache != NULL);

    char rule[] = "alert tcp any any -> any 80 (msg:\"persistent\"; content:\"persist\"; sid:7;)";
    RccRuleInput rules[] = {{.source = "persist.rules",
                             .data = (uint8_t *)rule,
                             .len = strlen(rule)}};
    RccCompileContext context;
    MakeContext(&context, "engine-persist", "version-persist");
    RccKey key = {.context = context, .rules = rules, .rules_count = 1};
    CompileState state = {.calls = 0, .payload = kArtifact, .payload_len = strlen(kArtifact)};
    RccBuildResult result;

    CHECK_RC(RccCacheGetOrBuild(cache, &key, TestCompileCallback, &state, &result));
    CHECK(result.outcome == RCC_REBUILT);
    CHECK(result.artifact.size == state.payload_len);
    CHECK(memcmp(result.artifact.data, kArtifact, state.payload_len) == 0);
    RccBufferFree(&result.artifact);
    CHECK(state.calls == 1);

    CHECK_RC(RccCacheGetOrBuild(cache, &key, TestCompileCallback, &state, &result));
    CHECK(result.outcome == RCC_HIT);
    CHECK(result.artifact.size == state.payload_len);
    CHECK(memcmp(result.artifact.data, kArtifact, state.payload_len) == 0);
    RccBufferFree(&result.artifact);
    CHECK(state.calls == 1);
    RccCacheClose(cache);

    cache = RccCacheOpen(&config);
    CHECK(cache != NULL);
    CHECK_RC(RccCacheGetOrBuild(cache, &key, TestCompileCallback, &state, &result));
    CHECK(result.outcome == RCC_HIT);
    CHECK(state.calls == 1);
    CHECK(memcmp(result.artifact.data, kArtifact, state.payload_len) == 0);
    RccBufferFree(&result.artifact);
    RccCacheClose(cache);
    RemoveDirectoryRecursive(directory);
    free(directory);
    printf("PASS cache hit and restart persistence\n");
    return 0;
}

static int TestTtlExpiryRebuild(void)
{
    char *directory = MakeTempDirectory();
    CHECK(directory != NULL);
    RccCacheConfig config = {.cache_dir = directory, .ttl_seconds = 1, .max_entries = 32};
    RccCache *cache = RccCacheOpen(&config);
    CHECK(cache != NULL);
    RccCacheSetClock(cache, FakeClockNs);
    g_fake_now_ns = 1000000000000ULL;

    char rule[] = "alert udp any any -> any 53 (msg:\"ttl\"; content:\"ttl\"; sid:8;)";
    RccRuleInput rules[] = {{.source = "ttl.rules",
                             .data = (uint8_t *)rule,
                             .len = strlen(rule)}};
    RccCompileContext context;
    MakeContext(&context, "engine-ttl", "version-ttl");
    RccKey key = {.context = context, .rules = rules, .rules_count = 1};
    CompileState state = {.calls = 0, .payload = kArtifact, .payload_len = strlen(kArtifact)};
    RccBuildResult result;

    CHECK_RC(RccCacheGetOrBuild(cache, &key, TestCompileCallback, &state, &result));
    CHECK(result.outcome == RCC_REBUILT);
    RccBufferFree(&result.artifact);
    CHECK(state.calls == 1);

    CHECK_RC(RccCacheGetOrBuild(cache, &key, TestCompileCallback, &state, &result));
    CHECK(result.outcome == RCC_HIT);
    RccBufferFree(&result.artifact);
    CHECK(state.calls == 1);

    g_fake_now_ns += 2ULL * 1000000000ULL;
    CHECK_RC(RccCacheGetOrBuild(cache, &key, TestCompileCallback, &state, &result));
    CHECK(result.outcome == RCC_REBUILT);
    RccBufferFree(&result.artifact);
    CHECK(state.calls == 2);

    RccBuildResult lookup;
    CHECK_RC(RccCacheLookup(cache, &result.identity, &lookup));
    CHECK(lookup.outcome == RCC_HIT);
    RccBufferFree(&lookup.artifact);
    RccCacheClose(cache);
    RemoveDirectoryRecursive(directory);
    free(directory);
    printf("PASS TTL expiry triggers rebuild\n");
    return 0;
}

static bool DirectoryHasPrefix(const char *directory, const char *prefix)
{
    DIR *dir = opendir(directory);
    if (dir == NULL)
        return false;
    bool found = false;
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (strncmp(entry->d_name, prefix, strlen(prefix)) == 0) {
            found = true;
            break;
        }
    }
    closedir(dir);
    return found;
}

static int TestCorruptTableRecovery(void)
{
    char *directory = MakeTempDirectory();
    CHECK(directory != NULL);
    RccCacheConfig config = {.cache_dir = directory, .ttl_seconds = 86400, .max_entries = 32};
    RccCache *cache = RccCacheOpen(&config);
    CHECK(cache != NULL);

    char rule[] = "alert tcp any any -> any 443 (msg:\"table\"; content:\"table\"; sid:9;)";
    RccRuleInput rules[] = {{.source = "table.rules",
                             .data = (uint8_t *)rule,
                             .len = strlen(rule)}};
    RccCompileContext context;
    MakeContext(&context, "engine-table", "version-table");
    RccKey key = {.context = context, .rules = rules, .rules_count = 1};
    CompileState state = {.calls = 0, .payload = kArtifact, .payload_len = strlen(kArtifact)};
    RccBuildResult result;
    CHECK_RC(RccCacheGetOrBuild(cache, &key, TestCompileCallback, &state, &result));
    RccBufferFree(&result.artifact);
    RccCacheClose(cache);

    char table_path[PATH_MAX];
    snprintf(table_path, sizeof(table_path), "%s/%s", directory, RCC_TABLE_FILENAME);
    FILE *table = fopen(table_path, "wb");
    CHECK(table != NULL);
    fputs("corrupt table contents without valid records or CRC\n", table);
    fclose(table);

    cache = RccCacheOpen(&config);
    CHECK(cache != NULL);
    RccCacheStats stats;
    CHECK_RC(RccCacheGetStats(cache, &stats));
    CHECK(stats.corrupt_tables >= 1);
    CHECK(DirectoryHasPrefix(directory, RCC_TABLE_FILENAME ".corrupt-"));

    state.calls = 0;
    CHECK_RC(RccCacheGetOrBuild(cache, &key, TestCompileCallback, &state, &result));
    CHECK(result.outcome == RCC_REBUILT);
    CHECK(state.calls == 1);
    RccBufferFree(&result.artifact);
    RccCacheClose(cache);
    RemoveDirectoryRecursive(directory);
    free(directory);
    printf("PASS corrupt table quarantined and cache rebuilt\n");
    return 0;
}

static int FindFirstArtifact(const char *artifact_directory, char *path, size_t path_size)
{
    DIR *dir = opendir(artifact_directory);
    if (dir == NULL)
        return RCC_EIO;
    struct dirent *entry;
    int found = RCC_EIO;
    while ((entry = readdir(dir)) != NULL) {
        size_t name_len = strlen(entry->d_name);
        if (name_len > 4 && strcmp(entry->d_name + name_len - 4, ".rcc") == 0) {
            int written = snprintf(path, path_size, "%s/%s", artifact_directory,
                    entry->d_name);
            if (written < 0 || (size_t)written >= path_size) {
                closedir(dir);
                return RCC_EIO;
            }
            found = RCC_OK;
            break;
        }
    }
    closedir(dir);
    return found;
}

static int TestCorruptArtifactRecovery(void)
{
    char *directory = MakeTempDirectory();
    CHECK(directory != NULL);
    RccCacheConfig config = {.cache_dir = directory, .ttl_seconds = 86400, .max_entries = 32};
    RccCache *cache = RccCacheOpen(&config);
    CHECK(cache != NULL);

    char rule[] = "alert tcp any any -> any 22 (msg:\"artifact\"; content:\"artifact\"; sid:10;)";
    RccRuleInput rules[] = {{.source = "artifact.rules",
                             .data = (uint8_t *)rule,
                             .len = strlen(rule)}};
    RccCompileContext context;
    MakeContext(&context, "engine-artifact", "version-artifact");
    RccKey key = {.context = context, .rules = rules, .rules_count = 1};
    CompileState state = {.calls = 0, .payload = kArtifact, .payload_len = strlen(kArtifact)};
    RccBuildResult result;
    CHECK_RC(RccCacheGetOrBuild(cache, &key, TestCompileCallback, &state, &result));
    RccIdentity identity = result.identity;
    RccBufferFree(&result.artifact);

    char artifact_directory[PATH_MAX];
    char artifact_path[PATH_MAX + 256];
    snprintf(artifact_directory, sizeof(artifact_directory), "%s/%s", directory,
            RCC_ARTIFACT_DIRNAME);
    CHECK_RC(FindFirstArtifact(artifact_directory, artifact_path, sizeof(artifact_path)));
    FILE *artifact = fopen(artifact_path, "wb");
    CHECK(artifact != NULL);
    fputs("damaged", artifact);
    fclose(artifact);

    RccBuildResult lookup;
    CHECK_RC(RccCacheLookup(cache, &identity, &lookup));
    CHECK(lookup.outcome == RCC_MISS);
    CHECK(lookup.artifact.data == NULL);
    RccCacheStats stats;
    CHECK_RC(RccCacheGetStats(cache, &stats));
    CHECK(stats.corrupt_artifacts >= 1);

    state.calls = 0;
    CHECK_RC(RccCacheGetOrBuild(cache, &key, TestCompileCallback, &state, &result));
    CHECK(result.outcome == RCC_REBUILT);
    CHECK(state.calls == 1);
    CHECK(result.artifact.size == state.payload_len);
    RccBufferFree(&result.artifact);
    RccCacheClose(cache);
    RemoveDirectoryRecursive(directory);
    free(directory);
    printf("PASS corrupt artifact checksum failure triggers rebuild\n");
    return 0;
}

static int TestFingerprintCollisionIsolation(void)
{
    RccTable table;
    RccTableInit(&table);
    RccTableEntry first;
    RccTableEntry second;
    memset(&first, 0, sizeof(first));
    memset(&second, 0, sizeof(second));
    memset(first.identity.key, 0x33, RCC_DIGEST_LEN);
    memset(second.identity.key, 0x33, RCC_DIGEST_LEN);
    memset(first.identity.content, 0x11, RCC_DIGEST_LEN);
    memset(second.identity.content, 0x22, RCC_DIGEST_LEN);
    memset(first.identity.context, 0x44, RCC_DIGEST_LEN);
    memset(second.identity.context, 0x55, RCC_DIGEST_LEN);
    snprintf(first.artifact_name, sizeof(first.artifact_name), "collision-a.rcc");
    snprintf(second.artifact_name, sizeof(second.artifact_name), "collision-b.rcc");
    first.artifact_size = 1;
    second.artifact_size = 2;
    first.created_ns = 1;
    second.created_ns = 2;
    first.expires_ns = 100;
    second.expires_ns = 100;

    CHECK_RC(RccTableUpsert(&table, &first));
    CHECK_RC(RccTableUpsert(&table, &second));
    CHECK(RccTableFind(&table, &first.identity) != NULL);
    CHECK(RccTableFind(&table, &second.identity) != NULL);
    CHECK(RccTableFindByKey(&table, first.identity.key) != NULL);

    char table_path[PATH_MAX];
    snprintf(table_path, sizeof(table_path), "/tmp/rcc-collision-table-%ld.vec", (long)getpid());
    CHECK_RC(RccTableSave(&table, table_path));
    RccTable loaded;
    RccTableInit(&loaded);
    CHECK_RC(RccTableLoad(&loaded, table_path));
    CHECK(loaded.count == 2);
    CHECK(RccTableFind(&loaded, &first.identity) != NULL);
    CHECK(RccTableFind(&loaded, &second.identity) != NULL);
    RccTableClear(&loaded);
    RccTableClear(&table);
    unlink(table_path);

    char *directory = MakeTempDirectory();
    CHECK(directory != NULL);
    RccCacheConfig config = {.cache_dir = directory, .ttl_seconds = 60, .max_entries = 32};
    RccCache *cache = RccCacheOpen(&config);
    CHECK(cache != NULL);

    RccIdentity id_a = first.identity;
    RccIdentity id_b = second.identity;
    const char payload_a[] = "artifact-for-collision-a";
    const char payload_b[] = "artifact-for-collision-b-longer";
    RccBuffer buffer_a = {.data = (uint8_t *)(void *)payload_a, .size = strlen(payload_a)};
    RccBuffer buffer_b = {.data = (uint8_t *)(void *)payload_b, .size = strlen(payload_b)};
    RccBuildResult result_a;
    RccBuildResult result_b;
    CHECK_RC(RccCachePublish(cache, &id_a, &buffer_a, 60, &result_a));
    CHECK_RC(RccCachePublish(cache, &id_b, &buffer_b, 60, &result_b));
    CHECK(result_b.collision_count >= 1);

    RccBuildResult lookup_a;
    RccBuildResult lookup_b;
    CHECK_RC(RccCacheLookup(cache, &id_a, &lookup_a));
    CHECK_RC(RccCacheLookup(cache, &id_b, &lookup_b));
    CHECK(lookup_a.outcome == RCC_HIT);
    CHECK(lookup_b.outcome == RCC_HIT);
    CHECK(lookup_a.artifact.size == strlen(payload_a));
    CHECK(lookup_b.artifact.size == strlen(payload_b));
    CHECK(memcmp(lookup_a.artifact.data, payload_a, strlen(payload_a)) == 0);
    CHECK(memcmp(lookup_b.artifact.data, payload_b, strlen(payload_b)) == 0);
    RccBufferFree(&result_a.artifact);
    RccBufferFree(&result_b.artifact);
    RccBufferFree(&lookup_a.artifact);
    RccBufferFree(&lookup_b.artifact);
    RccCacheClose(cache);
    RemoveDirectoryRecursive(directory);
    free(directory);
    printf("PASS fingerprint collision rows remain isolated\n");
    return 0;
}

typedef struct ThreadWorker {
    pthread_t thread;
    RccCache *cache;
    const RccKey *key;
    CompileState *state;
    pthread_barrier_t *barrier;
    RccBuildResult result;
    int rc;
} ThreadWorker;

static void *ConcurrentWorkerMain(void *argument)
{
    ThreadWorker *worker = argument;
    if (worker->barrier != NULL) {
        int barrier_rc = pthread_barrier_wait(worker->barrier);
        if (barrier_rc != 0 && barrier_rc != PTHREAD_BARRIER_SERIAL_THREAD)
            worker->rc = RCC_EIO;
    }
    worker->rc = RccCacheGetOrBuild(worker->cache, worker->key, TestCompileCallback,
            worker->state, &worker->result);
    return NULL;
}

static int TestConcurrentInProcessRebuild(void)
{
    enum { WORKER_COUNT = 16 };
    char *directory = MakeTempDirectory();
    CHECK(directory != NULL);
    RccCacheConfig config = {.cache_dir = directory, .ttl_seconds = 86400, .max_entries = 32};
    RccCache *cache = RccCacheOpen(&config);
    CHECK(cache != NULL);

    char rule[] = "alert tcp any any -> any 8080 (msg:\"concurrent\"; content:\"same\"; sid:11;)";
    RccRuleInput rules[] = {{.source = "concurrent.rules",
                             .data = (uint8_t *)rule,
                             .len = strlen(rule)}};
    RccCompileContext context;
    MakeContext(&context, "engine-concurrent", "version-concurrent");
    RccKey key = {.context = context, .rules = rules, .rules_count = 1};
    CompileState state = {.calls = 0, .payload = "concurrent-artifact",
                          .payload_len = strlen("concurrent-artifact"), .delay_ms = 250};

    pthread_barrier_t barrier;
    CHECK(pthread_barrier_init(&barrier, NULL, WORKER_COUNT + 1) == 0);
    ThreadWorker workers[WORKER_COUNT];
    memset(workers, 0, sizeof(workers));
    for (size_t i = 0; i < WORKER_COUNT; i++) {
        workers[i].cache = cache;
        workers[i].key = &key;
        workers[i].state = &state;
        workers[i].barrier = &barrier;
        CHECK(pthread_create(&workers[i].thread, NULL, ConcurrentWorkerMain, &workers[i]) == 0);
    }
    int barrier_rc = pthread_barrier_wait(&barrier);
    CHECK(barrier_rc == 0 || barrier_rc == PTHREAD_BARRIER_SERIAL_THREAD);
    for (size_t i = 0; i < WORKER_COUNT; i++)
        pthread_join(workers[i].thread, NULL);
    pthread_barrier_destroy(&barrier);

    int rebuilt = 0;
    int waited = 0;
    for (size_t i = 0; i < WORKER_COUNT; i++) {
        CHECK_RC(workers[i].rc);
        CHECK(workers[i].result.artifact.size == state.payload_len);
        CHECK(memcmp(workers[i].result.artifact.data, state.payload, state.payload_len) == 0);
        if (workers[i].result.outcome == RCC_REBUILT)
            rebuilt++;
        if (workers[i].result.outcome == RCC_WAIT_HIT)
            waited++;
        RccBufferFree(&workers[i].result.artifact);
    }
    CHECK(state.calls == 1);
    CHECK(rebuilt == 1);
    CHECK(waited == WORKER_COUNT - 1);

    RccCacheStats stats;
    CHECK_RC(RccCacheGetStats(cache, &stats));
    CHECK(stats.wait_hits == WORKER_COUNT - 1);
    RccCacheClose(cache);
    RemoveDirectoryRecursive(directory);
    free(directory);
    printf("PASS %d concurrent threads perform one rebuild\n", WORKER_COUNT);
    return 0;
}

static RccKey g_cross_process_key;
static RccRuleInput g_cross_process_rules;
static char g_cross_process_rule[] =
        "alert tcp any any -> any 9090 (msg:\"cross-process\"; content:\"lock\"; sid:12;)";

static int CrossProcessCompileCallback(void *user_data, const RccKey *key, RccBuffer *artifact)
{
    (void)key;
    const char *count_path = user_data;
    int fd = open(count_path, O_RDWR | O_CREAT, 0600);
    if (fd >= 0) {
        (void)flock(fd, LOCK_EX);
        char buffer[64] = {0};
        ssize_t bytes = pread(fd, buffer, sizeof(buffer) - 1, 0);
        uint64_t count = bytes > 0 ? strtoull(buffer, NULL, 10) : 0;
        count++;
        char encoded[32];
        int length = snprintf(encoded, sizeof(encoded), "%llu", (unsigned long long)count);
        ssize_t written = pwrite(fd, encoded, (size_t)length, 0);
        (void)written;
        (void)fsync(fd);
        (void)flock(fd, LOCK_UN);
        close(fd);
    }
    usleep(250000);
    static const char payload[] = "cross-process-artifact";
    uint8_t *data = malloc(sizeof(payload) - 1);
    if (data == NULL)
        return RCC_ENOMEM;
    memcpy(data, payload, sizeof(payload) - 1);
    artifact->data = data;
    artifact->size = sizeof(payload) - 1;
    return RCC_OK;
}

static int TestConcurrentProcessRebuild(void)
{
    enum { CHILD_COUNT = 4 };
    char *directory = MakeTempDirectory();
    CHECK(directory != NULL);
    char *count_path = NULL;
    CHECK(asprintf(&count_path, "%s/build-count", directory) >= 0);
    int count_fd = open(count_path, O_RDWR | O_CREAT | O_TRUNC, 0600);
    CHECK(count_fd >= 0);
    close(count_fd);

    g_cross_process_rules.source = "cross-process.rules";
    g_cross_process_rules.data = (uint8_t *)g_cross_process_rule;
    g_cross_process_rules.len = strlen(g_cross_process_rule);
    RccCompileContext context;
    MakeContext(&context, "engine-cross-process", "version-cross-process");
    g_cross_process_key.context = context;
    g_cross_process_key.rules = &g_cross_process_rules;
    g_cross_process_key.rules_count = 1;

    RccCacheConfig config = {.cache_dir = directory, .ttl_seconds = 86400, .max_entries = 32};
    pid_t children[CHILD_COUNT];
    for (size_t i = 0; i < CHILD_COUNT; i++) {
        pid_t pid = fork();
        if (pid < 0) {
            fprintf(stderr, "fork failed: %s\n", strerror(errno));
            return 1;
        }
        if (pid == 0) {
            RccCache *cache = RccCacheOpen(&config);
            if (cache == NULL)
                _exit(10);
            RccBuildResult result;
            int rc = RccCacheGetOrBuild(cache, &g_cross_process_key,
                    CrossProcessCompileCallback, count_path, &result);
            if (rc != RCC_OK ||
                result.artifact.size != strlen("cross-process-artifact") ||
                memcmp(result.artifact.data, "cross-process-artifact",
                        strlen("cross-process-artifact")) != 0) {
                RccBufferFree(&result.artifact);
                RccCacheClose(cache);
                _exit(11);
            }
            RccBufferFree(&result.artifact);
            RccCacheClose(cache);
            _exit(0);
        }
        children[i] = pid;
    }

    for (size_t i = 0; i < CHILD_COUNT; i++) {
        int status = 0;
        CHECK(waitpid(children[i], &status, 0) == children[i]);
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            fprintf(stderr, "child %zu failed status=%d\n", i, status);
            return 1;
        }
    }

    char count_buffer[64] = {0};
    count_fd = open(count_path, O_RDONLY);
    CHECK(count_fd >= 0);
    ssize_t bytes = read(count_fd, count_buffer, sizeof(count_buffer) - 1);
    close(count_fd);
    CHECK(bytes > 0);
    uint64_t build_count = strtoull(count_buffer, NULL, 10);
    printf("INFO cross-process compile callback count: %" PRIu64 "\n", build_count);
    CHECK(build_count == 1);

    free(count_path);
    RemoveDirectoryRecursive(directory);
    free(directory);
    printf("PASS %d processes coordinate one rebuild\n", CHILD_COUNT);
    return 0;
}

int main(void)
{
    int (*tests[])(void) = {
            TestFingerprintKeysAndContentChange,
            TestFingerprintPerformance100k,
            TestCacheHitAndPersistence,
            TestTtlExpiryRebuild,
            TestCorruptTableRecovery,
            TestCorruptArtifactRecovery,
            TestFingerprintCollisionIsolation,
            TestConcurrentInProcessRebuild,
            TestConcurrentProcessRebuild,
    };
    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        int rc = tests[i]();
        if (rc != 0)
            return rc;
    }
    printf("ALL RULE COMPILE CACHE TESTS PASSED\n");
    return 0;
}
