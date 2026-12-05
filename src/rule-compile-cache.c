#ifdef UNITTESTS
#include "suricata-common.h"
#endif

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "rule-compile-cache.h"

#include <stdarg.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define RCC_TABLE_MAGIC "RCC-TABLE-1\n"
#define RCC_RECORD_TAG "RCCREC"

static uint32_t rcc_crc_table[256];
static pthread_once_t rcc_crc_once = PTHREAD_ONCE_INIT;

static uint64_t RccNowNs(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0)
        return 0;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static uint32_t RccBe32Load(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) |
           (uint32_t)p[3];
}

static void RccBe32Store(uint8_t *p, uint32_t value)
{
    p[0] = (uint8_t)(value >> 24);
    p[1] = (uint8_t)(value >> 16);
    p[2] = (uint8_t)(value >> 8);
    p[3] = (uint8_t)value;
}

static void RccBe64Store(uint8_t *p, uint64_t value)
{
    for (int i = 0; i < 8; i++)
        p[i] = (uint8_t)(value >> (56 - i * 8));
}

static uint32_t RccRotr32(uint32_t value, unsigned int bits)
{
    return (value >> bits) | (value << (32 - bits));
}

static const uint32_t RCC_SHA256_K[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U,
    0x923f82a4U, 0xab1c5ed5U, 0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
    0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U, 0xe49b69c1U, 0xefbe4786U,
    0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U,
    0x06ca6351U, 0x14292967U, 0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
    0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U, 0xa2bfe8a1U, 0xa81a664bU,
    0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU,
    0x5b9cca4fU, 0x682e6ff3U, 0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
    0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U,
};

void RccSha256Init(RccSha256 *ctx)
{
    memset(ctx, 0, sizeof(*ctx));
    ctx->state[0] = 0x6a09e667U;
    ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U;
    ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU;
    ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU;
    ctx->state[7] = 0x5be0cd19U;
}

static void RccSha256Transform(RccSha256 *ctx, const uint8_t *block)
{
    uint32_t work[64] = {0};
    for (unsigned int i = 0; i < 16; i++)
        work[i] = RccBe32Load(block + i * 4);
    for (unsigned int i = 16; i < 64; i++) {
        uint32_t s0 = RccRotr32(work[i - 15], 7) ^ RccRotr32(work[i - 15], 18) ^
                      (work[i - 15] >> 3);
        uint32_t s1 = RccRotr32(work[i - 2], 17) ^ RccRotr32(work[i - 2], 19) ^
                      (work[i - 2] >> 10);
        work[i] = work[i - 16] + s0 + work[i - 7] + s1;
    }

    uint32_t a = ctx->state[0];
    uint32_t b = ctx->state[1];
    uint32_t c = ctx->state[2];
    uint32_t d = ctx->state[3];
    uint32_t e = ctx->state[4];
    uint32_t f = ctx->state[5];
    uint32_t g = ctx->state[6];
    uint32_t h = ctx->state[7];

    for (unsigned int i = 0; i < 64; i++) {
        uint32_t s1 = RccRotr32(e, 6) ^ RccRotr32(e, 11) ^ RccRotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + s1 + ch + RCC_SHA256_K[i] + work[i];
        uint32_t s0 = RccRotr32(a, 2) ^ RccRotr32(a, 13) ^ RccRotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = s0 + maj;
        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

void RccSha256Update(RccSha256 *ctx, const void *data, size_t len)
{
    const uint8_t *bytes = data;
    size_t offset = 0;

    if (ctx->buffer_len > 0) {
        size_t take = 64U - ctx->buffer_len;
        if (take > len)
            take = len;
        memcpy(ctx->buffer + ctx->buffer_len, bytes, take);
        ctx->buffer_len += take;
        offset += take;
        if (ctx->buffer_len == 64) {
            RccSha256Transform(ctx, ctx->buffer);
            ctx->buffer_len = 0;
        }
    }

    while (offset + 64U <= len) {
        RccSha256Transform(ctx, bytes + offset);
        offset += 64;
    }

    if (offset < len) {
        memcpy(ctx->buffer, bytes + offset, len - offset);
        ctx->buffer_len = len - offset;
    }

    ctx->bit_length += (uint64_t)len * 8U;
}

void RccSha256Final(RccSha256 *ctx, uint8_t output[RCC_DIGEST_LEN])
{
    uint64_t bit_length = ctx->bit_length;
    ctx->buffer[ctx->buffer_len++] = 0x80U;

    if (ctx->buffer_len > 56U) {
        memset(ctx->buffer + ctx->buffer_len, 0, 64U - ctx->buffer_len);
        RccSha256Transform(ctx, ctx->buffer);
        ctx->buffer_len = 0;
    }

    memset(ctx->buffer + ctx->buffer_len, 0, 56U - ctx->buffer_len);
    RccBe64Store(ctx->buffer + 56, bit_length);
    RccSha256Transform(ctx, ctx->buffer);

    for (unsigned int i = 0; i < 8; i++)
        RccBe32Store(output + i * 4, ctx->state[i]);
}

void RccSha256Buffer(const uint8_t *data, size_t len, uint8_t output[RCC_DIGEST_LEN])
{
    RccSha256 ctx;
    RccSha256Init(&ctx);
    RccSha256Update(&ctx, data, len);
    RccSha256Final(&ctx, output);
}

static int RccHexValue(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

void RccDigestToHex(const uint8_t digest[RCC_DIGEST_LEN], char hex[RCC_DIGEST_HEX_LEN + 1])
{
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < RCC_DIGEST_LEN; i++) {
        hex[i * 2] = digits[digest[i] >> 4];
        hex[i * 2 + 1] = digits[digest[i] & 0x0f];
    }
    hex[RCC_DIGEST_HEX_LEN] = '\0';
}

int RccDigestFromHex(const char *hex, uint8_t digest[RCC_DIGEST_LEN])
{
    if (hex == NULL || strlen(hex) != RCC_DIGEST_HEX_LEN)
        return RCC_EINVAL;
    for (size_t i = 0; i < RCC_DIGEST_LEN; i++) {
        int high = RccHexValue(hex[i * 2]);
        int low = RccHexValue(hex[i * 2 + 1]);
        if (high < 0 || low < 0)
            return RCC_EINVAL;
        digest[i] = (uint8_t)((high << 4) | low);
    }
    return RCC_OK;
}

void RccIdentityToHex(const RccIdentity *identity, char hex[RCC_ID_HEX_SIZE])
{
    RccDigestToHex(identity->key, hex);
    RccDigestToHex(identity->content, hex + RCC_DIGEST_HEX_LEN);
    RccDigestToHex(identity->context, hex + RCC_DIGEST_HEX_LEN * 2);
    hex[RCC_DIGEST_HEX_LEN * 3] = '\0';
}

int RccIdentityFromHex(const char *hex, RccIdentity *identity)
{
    if (hex == NULL || strlen(hex) != RCC_DIGEST_HEX_LEN * 3)
        return RCC_EINVAL;
    char part[RCC_DIGEST_HEX_LEN + 1];
    memcpy(part, hex, RCC_DIGEST_HEX_LEN);
    part[RCC_DIGEST_HEX_LEN] = '\0';
    if (RccDigestFromHex(part, identity->key) != RCC_OK)
        return RCC_EINVAL;
    memcpy(part, hex + RCC_DIGEST_HEX_LEN, RCC_DIGEST_HEX_LEN);
    part[RCC_DIGEST_HEX_LEN] = '\0';
    if (RccDigestFromHex(part, identity->content) != RCC_OK)
        return RCC_EINVAL;
    memcpy(part, hex + RCC_DIGEST_HEX_LEN * 2, RCC_DIGEST_HEX_LEN);
    part[RCC_DIGEST_HEX_LEN] = '\0';
    if (RccDigestFromHex(part, identity->context) != RCC_OK)
        return RCC_EINVAL;
    return RCC_OK;
}

bool RccIdentityEqual(const RccIdentity *a, const RccIdentity *b)
{
    return memcmp(a, b, sizeof(*a)) == 0;
}

static void RccHashBytes(RccSha256 *hasher, const void *data, size_t len)
{
    if (len > 0)
        RccSha256Update(hasher, data, len);
}

static void RccHashU32(RccSha256 *hasher, uint32_t value)
{
    uint8_t encoded[4];
    encoded[0] = (uint8_t)value;
    encoded[1] = (uint8_t)(value >> 8);
    encoded[2] = (uint8_t)(value >> 16);
    encoded[3] = (uint8_t)(value >> 24);
    RccHashBytes(hasher, encoded, sizeof(encoded));
}

static void RccHashU64(RccSha256 *hasher, uint64_t value)
{
    uint8_t encoded[8];
    for (unsigned int i = 0; i < 8; i++)
        encoded[i] = (uint8_t)(value >> (i * 8));
    RccHashBytes(hasher, encoded, sizeof(encoded));
}

static void RccHashString(RccSha256 *hasher, const char *value)
{
    const char *safe = value != NULL ? value : "";
    size_t length = strlen(safe);
    RccHashU64(hasher, (uint64_t)length);
    RccHashBytes(hasher, safe, length);
}

void RccContentHasherInit(RccSha256 *hasher)
{
    static const char domain[] = "suricata:rule-compile-cache:content:v1";
    RccSha256Init(hasher);
    RccHashBytes(hasher, domain, sizeof(domain) - 1);
}

void RccContentHasherAddRule(RccSha256 *hasher, const char *source,
        const uint8_t *rule, size_t rule_len)
{
    RccHashString(hasher, source);
    RccHashU64(hasher, (uint64_t)rule_len);
    RccHashBytes(hasher, rule, rule_len);
}

void RccContentHasherFinal(RccSha256 *hasher, uint8_t content[RCC_DIGEST_LEN])
{
    RccSha256Final(hasher, content);
}

int RccContentFingerprintCompute(const RccRuleInput *rules, size_t rules_count,
        uint8_t content[RCC_DIGEST_LEN])
{
    if (content == NULL || (rules_count > 0 && rules == NULL))
        return RCC_EINVAL;
    RccSha256 hasher;
    RccContentHasherInit(&hasher);
    for (size_t i = 0; i < rules_count; i++) {
        if (rules[i].len > 0 && rules[i].data == NULL)
            return RCC_EINVAL;
        RccContentHasherAddRule(&hasher, rules[i].source, rules[i].data, rules[i].len);
    }
    RccContentHasherFinal(&hasher, content);
    return RCC_OK;
}

int RccIdentityCompute(const RccCompileContext *context, const uint8_t content[RCC_DIGEST_LEN],
        RccIdentity *identity)
{
    if (context == NULL || content == NULL || identity == NULL)
        return RCC_EINVAL;
    if (context->key_format_version != RCC_KEY_FORMAT_VERSION)
        return RCC_EINVAL;
    if (context->options_count > 0 && context->options == NULL)
        return RCC_EINVAL;

    RccSha256 context_hash;
    static const char context_domain[] = "suricata:rule-compile-cache:context:v1";
    RccSha256Init(&context_hash);
    RccHashBytes(&context_hash, context_domain, sizeof(context_domain) - 1);
    RccHashU32(&context_hash, context->key_format_version);
    RccHashString(&context_hash, context->engine_version);
    RccHashString(&context_hash, context->ruleset_id);
    RccHashString(&context_hash, context->ruleset_version);
    RccHashU64(&context_hash, (uint64_t)context->options_count);
    for (size_t i = 0; i < context->options_count; i++) {
        RccHashString(&context_hash, context->options[i].name);
        RccHashString(&context_hash, context->options[i].value);
    }
    RccSha256Final(&context_hash, identity->context);

    RccSha256 key_hash;
    static const char key_domain[] = "suricata:rule-compile-cache:key:v1";
    RccSha256Init(&key_hash);
    RccHashBytes(&key_hash, key_domain, sizeof(key_domain) - 1);
    RccHashBytes(&key_hash, content, RCC_DIGEST_LEN);
    RccHashBytes(&key_hash, identity->context, RCC_DIGEST_LEN);
    RccSha256Final(&key_hash, identity->key);
    memcpy(identity->content, content, RCC_DIGEST_LEN);
    return RCC_OK;
}

int RccRulesetIdentityCompute(const RccKey *key, RccIdentity *identity)
{
    if (key == NULL || identity == NULL)
        return RCC_EINVAL;
    uint8_t content[RCC_DIGEST_LEN];
    int rc = RccContentFingerprintCompute(key->rules, key->rules_count, content);
    if (rc != RCC_OK)
        return rc;
    return RccIdentityCompute(&key->context, content, identity);
}

void RccBufferFree(RccBuffer *buffer)
{
    if (buffer == NULL)
        return;
    free(buffer->data);
    buffer->data = NULL;
    buffer->size = 0;
}

static void RccCrcInitOnce(void)
{
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t value = i;
        for (unsigned int bit = 0; bit < 8; bit++)
            value = (value & 1U) ? (0xedb88320U ^ (value >> 1)) : (value >> 1);
        rcc_crc_table[i] = value;
    }
}

static uint32_t RccCrc32(const void *data, size_t len)
{
    pthread_once(&rcc_crc_once, RccCrcInitOnce);
    const uint8_t *bytes = data;
    if (bytes == NULL)
        return 0;
    uint32_t crc = 0xffffffffU;
    for (size_t i = 0; i < len; i++)
        crc = rcc_crc_table[(crc ^ bytes[i]) & 0xffU] ^ (crc >> 8);
    return crc ^ 0xffffffffU;
}

typedef struct RccString {
    char *data;
    size_t len;
    size_t capacity;
} RccString;

#if defined(__GNUC__)
#define RCC_PRINTF_FORMAT_ATTR __attribute__((format(printf, 2, 3)))
#else
#define RCC_PRINTF_FORMAT_ATTR
#endif

static int RccStringReserve(RccString *string, size_t extra)
{
    if (string->len + extra + 1 <= string->capacity)
        return RCC_OK;
    size_t capacity = string->capacity ? string->capacity : 128;
    while (capacity < string->len + extra + 1)
        capacity *= 2;
    char *grown = realloc(string->data, capacity);
    if (grown == NULL)
        return RCC_ENOMEM;
    string->data = grown;
    string->capacity = capacity;
    return RCC_OK;
}

static int RccStringAppend(RccString *string, const char *text)
{
    size_t length = strlen(text);
    int rc = RccStringReserve(string, length);
    if (rc != RCC_OK)
        return rc;
    memcpy(string->data + string->len, text, length + 1);
    string->len += length;
    return RCC_OK;
}

static RCC_PRINTF_FORMAT_ATTR int RccStringAppendF(RccString *string, const char *format, ...)
{
    va_list args;
    va_start(args, format);
    va_list check;
    va_copy(check, args);
    int needed = vsnprintf(NULL, 0, format, check);
    va_end(check);
    if (needed < 0) {
        va_end(args);
        return RCC_EINVAL;
    }
    int rc = RccStringReserve(string, (size_t)needed);
    if (rc != RCC_OK) {
        va_end(args);
        return rc;
    }
    vsnprintf(string->data + string->len, (size_t)(needed + 1), format, args);
    va_end(args);
    string->len += (size_t)needed;
    return RCC_OK;
}

static void RccStringFree(RccString *string)
{
    free(string->data);
    memset(string, 0, sizeof(*string));
}

static char *RccJoinPath(const char *directory, const char *name)
{
    size_t directory_len = strlen(directory);
    bool needs_slash = directory_len > 0 && directory[directory_len - 1] != '/';
    size_t length = directory_len + (needs_slash ? 1 : 0) + strlen(name) + 1;
    char *path = malloc(length);
    if (path == NULL)
        return NULL;
    snprintf(path, length, "%s%s%s", directory, needs_slash ? "/" : "", name);
    return path;
}

static int RccMakeDirectoryP(const char *path)
{
    char *copy = strdup(path);
    if (copy == NULL)
        return RCC_ENOMEM;
    for (char *cursor = copy + 1; *cursor != '\0'; cursor++) {
        if (*cursor != '/')
            continue;
        *cursor = '\0';
        if (mkdir(copy, 0700) != 0 && errno != EEXIST) {
            free(copy);
            return RCC_EIO;
        }
        *cursor = '/';
    }
    if (mkdir(path, 0700) != 0 && errno != EEXIST) {
        free(copy);
        return RCC_EIO;
    }
    free(copy);
    return RCC_OK;
}

static int RccReadWholeFile(const char *path, RccBuffer *buffer)
{
    FILE *file = fopen(path, "rb");
    if (file == NULL)
        return RCC_EIO;
    struct stat st;
    if (fstat(fileno(file), &st) != 0 || !S_ISREG(st.st_mode)) {
        fclose(file);
        return RCC_EIO;
    }
    size_t size = (size_t)st.st_size;
    uint8_t *data = malloc(size == 0 ? 1 : size);
    if (data == NULL) {
        fclose(file);
        return RCC_ENOMEM;
    }
    size_t read_count = fread(data, 1, size, file);
    if (read_count != size || ferror(file)) {
        free(data);
        fclose(file);
        return RCC_EIO;
    }
    if (fclose(file) != 0) {
        free(data);
        return RCC_EIO;
    }
    buffer->data = data;
    buffer->size = size;
    return RCC_OK;
}

static int RccFsyncDirectory(const char *path)
{
    char *directory = strdup(path);
    if (directory == NULL)
        return RCC_ENOMEM;
    char *slash = strrchr(directory, '/');
    if (slash != NULL) {
        if (slash == directory)
            directory[1] = '\0';
        else
            *slash = '\0';
    } else {
        free(directory);
        directory = strdup(".");
        if (directory == NULL)
            return RCC_ENOMEM;
    }
    int fd = open(directory, O_RDONLY | O_DIRECTORY);
    free(directory);
    if (fd < 0)
        return RCC_EIO;
    int rc = fsync(fd);
    close(fd);
    return rc == 0 ? RCC_OK : RCC_EIO;
}

static int RccWriteFileAtomic(const char *path, const uint8_t *data, size_t len)
{
    static unsigned int temp_counter;
    char *temp_path = NULL;
    if (asprintf(&temp_path, "%s.tmp.%ld.%u", path, (long)getpid(),
                __sync_fetch_and_add(&temp_counter, 1U)) < 0)
        return RCC_ENOMEM;

    int fd = open(temp_path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) {
        free(temp_path);
        return RCC_EIO;
    }

    size_t offset = 0;
    while (offset < len) {
        ssize_t written = write(fd, data + offset, len - offset);
        if (written < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            unlink(temp_path);
            free(temp_path);
            return RCC_EIO;
        }
        offset += (size_t)written;
    }
    if (fsync(fd) != 0 || close(fd) != 0) {
        unlink(temp_path);
        free(temp_path);
        return RCC_EIO;
    }
    if (rename(temp_path, path) != 0) {
        unlink(temp_path);
        free(temp_path);
        return RCC_EIO;
    }
    free(temp_path);
    (void)RccFsyncDirectory(path);
    return RCC_OK;
}

typedef struct RccFileLock {
    int fd;
} RccFileLock;

static RccFileLock *RccFileLockAcquire(const char *path)
{
    RccFileLock *lock = calloc(1, sizeof(*lock));
    if (lock == NULL)
        return NULL;
    lock->fd = open(path, O_RDWR | O_CREAT, 0600);
    if (lock->fd < 0) {
        free(lock);
        return NULL;
    }
    while (flock(lock->fd, LOCK_EX) != 0) {
        if (errno != EINTR) {
            close(lock->fd);
            free(lock);
            return NULL;
        }
    }
    return lock;
}

static void RccFileLockRelease(RccFileLock *lock)
{
    if (lock == NULL)
        return;
    if (lock->fd >= 0) {
        (void)flock(lock->fd, LOCK_UN);
        close(lock->fd);
    }
    free(lock);
}

void RccTableInit(RccTable *table)
{
    memset(table, 0, sizeof(*table));
}

void RccTableClear(RccTable *table)
{
    free(table->entries);
    memset(table, 0, sizeof(*table));
}

const RccTableEntry *RccTableFind(const RccTable *table, const RccIdentity *identity)
{
    if (table == NULL || identity == NULL)
        return NULL;
    for (size_t i = 0; i < table->count; i++) {
        if (RccIdentityEqual(&table->entries[i].identity, identity))
            return &table->entries[i];
    }
    return NULL;
}

const RccTableEntry *RccTableFindByKey(const RccTable *table, const uint8_t key[RCC_DIGEST_LEN])
{
    if (table == NULL || key == NULL)
        return NULL;
    for (size_t i = 0; i < table->count; i++) {
        if (memcmp(table->entries[i].identity.key, key, RCC_DIGEST_LEN) == 0)
            return &table->entries[i];
    }
    return NULL;
}

int RccTableUpsert(RccTable *table, const RccTableEntry *entry)
{
    if (table == NULL || entry == NULL)
        return RCC_EINVAL;
    for (size_t i = 0; i < table->count; i++) {
        if (RccIdentityEqual(&table->entries[i].identity, &entry->identity)) {
            table->entries[i] = *entry;
            return RCC_OK;
        }
    }
    if (table->count == table->capacity) {
        size_t capacity = table->capacity == 0 ? 16 : table->capacity * 2;
        RccTableEntry *grown = realloc(table->entries, capacity * sizeof(*grown));
        if (grown == NULL)
            return RCC_ENOMEM;
        table->entries = grown;
        table->capacity = capacity;
    }
    table->entries[table->count++] = *entry;
    return RCC_OK;
}

int RccTableRemove(RccTable *table, const RccIdentity *identity)
{
    if (table == NULL || identity == NULL)
        return RCC_EINVAL;
    for (size_t i = 0; i < table->count; i++) {
        if (RccIdentityEqual(&table->entries[i].identity, identity)) {
            memmove(&table->entries[i], &table->entries[i + 1],
                    (table->count - i - 1) * sizeof(*table->entries));
            table->count--;
            return RCC_OK;
        }
    }
    return RCC_OK;
}

static int RccParseU64(const char *text, uint64_t *value)
{
    if (text == NULL || *text == '\0')
        return RCC_EINVAL;
    errno = 0;
    char *end = NULL;
    unsigned long long parsed = strtoull(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0')
        return RCC_EINVAL;
    *value = (uint64_t)parsed;
    return RCC_OK;
}

static bool RccArtifactNameValid(const char *name)
{
    if (name == NULL || strlen(name) == 0 || strlen(name) >= RCC_MAX_NAME_LEN)
        return false;
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
        return false;
    if (strchr(name, '/') != NULL || strchr(name, '\\') != NULL)
        return false;
    for (const char *p = name; *p != '\0'; p++) {
        if (!isalnum((unsigned char)*p) && *p != '.' && *p == '_' && *p != '-')
            return false;
    }
    return true;
}

int RccTableSave(const RccTable *table, const char *path)
{
    if (table == NULL || path == NULL)
        return RCC_EINVAL;
    RccString output;
    memset(&output, 0, sizeof(output));
    if (RccStringAppend(&output, RCC_TABLE_MAGIC) != RCC_OK)
        goto nomem;

    for (size_t i = 0; i < table->count; i++) {
        const RccTableEntry *entry = &table->entries[i];
        char identity_hex[RCC_ID_HEX_SIZE];
        char artifact_hex[RCC_DIGEST_HEX_LEN + 1];
        RccIdentityToHex(&entry->identity, identity_hex);
        RccDigestToHex(entry->artifact_sha256, artifact_hex);

        RccString record;
        memset(&record, 0, sizeof(record));
        int rc = RccStringAppendF(&record,
                "%s\t%s\t%s\t%s\t%" PRIu64 "\t%" PRIu64 "\t%" PRIu64 "\t%" PRIu64
                "\t%u\t%u",
                RCC_RECORD_TAG, identity_hex, entry->artifact_name, artifact_hex,
                entry->artifact_size, entry->created_ns, entry->expires_ns, entry->ttl_ns,
                entry->collision_count, entry->flags);
        if (rc != RCC_OK) {
            RccStringFree(&record);
            goto nomem;
        }
        uint32_t crc = RccCrc32(record.data, record.len);
        rc = RccStringAppendF(&output, "%s\t%08" PRIx32 "\n", record.data, crc);
        RccStringFree(&record);
        if (rc != RCC_OK)
            goto nomem;
    }

    int rc = RccWriteFileAtomic(path, (const uint8_t *)output.data, output.len);
    RccStringFree(&output);
    return rc;

nomem:
    RccStringFree(&output);
    return RCC_ENOMEM;
}

int RccTableLoad(RccTable *table, const char *path)
{
    if (table == NULL || path == NULL)
        return RCC_EINVAL;
    RccBuffer file = {0};
    int rc = RccReadWholeFile(path, &file);
    if (rc != RCC_OK) {
        if (errno == ENOENT)
            return RCC_OK;
        return RCC_ECORRUPT;
    }
    size_t file_size = file.size;

    char *text = malloc(file_size + 1);
    if (text == NULL) {
        RccBufferFree(&file);
        return RCC_ENOMEM;
    }
    memcpy(text, file.data, file_size);
    text[file_size] = '\0';
    RccBufferFree(&file);

    RccTable loaded;
    RccTableInit(&loaded);
    bool failed = false;
    char *cursor = text;

    if (file_size < strlen(RCC_TABLE_MAGIC) ||
        memcmp(text, RCC_TABLE_MAGIC, strlen(RCC_TABLE_MAGIC)) != 0) {
        failed = true;
        goto out;
    }
    cursor += strlen(RCC_TABLE_MAGIC);

    while (*cursor != '\0') {
        char *line_end = strchr(cursor, '\n');
        if (line_end != NULL)
            *line_end = '\0';
        if (*cursor != '\0') {
            char *crc_tab = strrchr(cursor, '\t');
            if (crc_tab == NULL) {
                failed = true;
                break;
            }
            size_t payload_len = (size_t)(crc_tab - cursor);
            char *crc_text = crc_tab + 1;
            char *crc_end = NULL;
            errno = 0;
            unsigned long expected_crc = strtoul(crc_text, &crc_end, 16);
            if (errno != 0 || crc_end == crc_text || *crc_end != '\0' ||
                RccCrc32(cursor, payload_len) != (uint32_t)expected_crc) {
                failed = true;
                break;
            }
            *crc_tab = '\0';

            char *fields[12];
            size_t field_count = 0;
            char *field = cursor;
            fields[field_count++] = field;
            for (char *p = cursor; p < crc_tab; p++) {
                if (*p == '\t') {
                    *p = '\0';
                    if (field_count >= sizeof(fields) / sizeof(fields[0])) {
                        failed = true;
                        break;
                    }
                    fields[field_count++] = p + 1;
                }
            }
            if (failed || field_count != 10) {
                failed = true;
                break;
            }

            RccTableEntry entry;
            memset(&entry, 0, sizeof(entry));
            uint64_t collision_count = 0;
            uint64_t flags_value = 0;
            if (strcmp(fields[0], RCC_RECORD_TAG) != 0 ||
                RccIdentityFromHex(fields[1], &entry.identity) != RCC_OK ||
                !RccArtifactNameValid(fields[2]) ||
                RccDigestFromHex(fields[3], entry.artifact_sha256) != RCC_OK ||
                RccParseU64(fields[4], &entry.artifact_size) != RCC_OK ||
                RccParseU64(fields[5], &entry.created_ns) != RCC_OK ||
                RccParseU64(fields[6], &entry.expires_ns) != RCC_OK ||
                RccParseU64(fields[7], &entry.ttl_ns) != RCC_OK ||
                RccParseU64(fields[8], &collision_count) != RCC_OK ||
                RccParseU64(fields[9], &flags_value) != RCC_OK) {
                failed = true;
                break;
            }
            entry.collision_count = (uint32_t)collision_count;
            entry.flags = (uint32_t)flags_value;
            snprintf(entry.artifact_name, sizeof(entry.artifact_name), "%s", fields[2]);
            if (entry.expires_ns < entry.created_ns ||
                entry.ttl_ns > UINT64_MAX / 2) {
                failed = true;
                break;
            }
            if (RccTableUpsert(&loaded, &entry) != RCC_OK) {
                failed = true;
                break;
            }
        }
        if (line_end == NULL)
            break;
        cursor = line_end + 1;
    }

out:
    free(text);
    if (failed) {
        RccTableClear(&loaded);
        RccTableClear(table);
        return RCC_ECORRUPT;
    }
    RccTableClear(table);
    *table = loaded;
    return RCC_OK;
}

typedef struct RccBuildJob {
    RccIdentity identity;
    bool done;
    int result;
    struct RccBuildJob *next;
} RccBuildJob;

struct RccCache {
    char *directory;
    char *table_path;
    char *table_lock_path;
    char *artifact_directory;
    char *key_lock_directory;
    uint64_t ttl_ns;
    uint32_t max_entries;
    RccTable table;
    pthread_mutex_t mutex;
    pthread_cond_t condition;
    RccBuildJob *jobs;
    RccClockFn clock;
    RccCacheStats stats;
};

static uint64_t RccCacheNow(const RccCache *cache)
{
    return cache->clock != NULL ? cache->clock() : RccNowNs();
}

static void RccCacheQuarantineTable(RccCache *cache)
{
    char *quarantine_path = NULL;
    if (asprintf(&quarantine_path, "%s.corrupt-%" PRIu64 "-%ld", cache->table_path,
                RccCacheNow(cache), (long)getpid()) < 0)
        return;
    if (rename(cache->table_path, quarantine_path) != 0)
        (void)unlink(cache->table_path);
    free(quarantine_path);
}

static int RccCacheReloadTableLocked(RccCache *cache, bool *corrupt)
{
    RccTable loaded;
    RccTableInit(&loaded);
    int rc = RccTableLoad(&loaded, cache->table_path);
    if (rc == RCC_ECORRUPT) {
        cache->stats.corrupt_tables++;
        RccCacheQuarantineTable(cache);
        RccTableClear(&loaded);
        RccTableClear(&cache->table);
        if (corrupt != NULL)
            *corrupt = true;
        return RCC_ECORRUPT;
    }
    if (rc != RCC_OK) {
        RccTableClear(&loaded);
        return rc;
    }
    RccTableClear(&cache->table);
    cache->table = loaded;
    if (corrupt != NULL)
        *corrupt = false;
    return RCC_OK;
}

static char *RccCacheKeyLockPath(const RccCache *cache, const uint8_t key[RCC_DIGEST_LEN])
{
    char key_hex[RCC_DIGEST_HEX_LEN + 1];
    RccDigestToHex(key, key_hex);
    return RccJoinPath(cache->key_lock_directory, key_hex);
}

static int RccCacheArtifactPath(const RccCache *cache, const RccIdentity *identity,
        char **path, char artifact_name[RCC_MAX_NAME_LEN])
{
    char key_hex[RCC_DIGEST_HEX_LEN + 1];
    char content_suffix[9];
    RccDigestToHex(identity->key, key_hex);
    snprintf(content_suffix, sizeof(content_suffix), "%02x%02x%02x%02x",
            identity->content[0], identity->content[1], identity->content[2],
            identity->content[3]);
    int written = snprintf(artifact_name, RCC_MAX_NAME_LEN, "%s-%s.rcc", key_hex,
            content_suffix);
    if (written < 0 || (size_t)written >= RCC_MAX_NAME_LEN)
        return RCC_EINVAL;
    *path = RccJoinPath(cache->artifact_directory, artifact_name);
    return *path != NULL ? RCC_OK : RCC_ENOMEM;
}

static int RccCacheReadEntryArtifact(const RccCache *cache, const RccTableEntry *entry,
        RccBuffer *artifact)
{
    char *path = RccJoinPath(cache->artifact_directory, entry->artifact_name);
    if (path == NULL)
        return RCC_ENOMEM;
    int rc = RccReadWholeFile(path, artifact);
    free(path);
    if (rc != RCC_OK)
        return RCC_EIO;
    if (artifact->size != entry->artifact_size) {
        RccBufferFree(artifact);
        return RCC_ECORRUPT;
    }
    uint8_t digest[RCC_DIGEST_LEN];
    RccSha256Buffer(artifact->data, artifact->size, digest);
    if (memcmp(digest, entry->artifact_sha256, RCC_DIGEST_LEN) != 0) {
        RccBufferFree(artifact);
        return RCC_ECORRUPT;
    }
    return RCC_OK;
}

static void RccCacheDeleteEntryArtifact(RccCache *cache, const RccTableEntry *entry)
{
    char *path = RccJoinPath(cache->artifact_directory, entry->artifact_name);
    if (path != NULL) {
        (void)unlink(path);
        free(path);
    }
}

static void RccCacheEvictToLimit(RccTable *table, RccCache *cache)
{
    while (table->count > cache->max_entries) {
        size_t victim = 0;
        uint64_t oldest = UINT64_MAX;
        for (size_t i = 0; i < table->count; i++) {
            if (table->entries[i].created_ns < oldest) {
                oldest = table->entries[i].created_ns;
                victim = i;
            }
        }
        RccCacheDeleteEntryArtifact(cache, &table->entries[victim]);
        (void)RccTableRemove(table, &table->entries[victim].identity);
    }
}

static int RccCachePersistEntryLocked(RccCache *cache, RccTableEntry *entry)
{
    RccFileLock *table_lock = RccFileLockAcquire(cache->table_lock_path);
    if (table_lock == NULL)
        return RCC_ELOCK;

    RccTable disk;
    RccTableInit(&disk);
    int rc = RccTableLoad(&disk, cache->table_path);
    if (rc == RCC_ECORRUPT) {
        cache->stats.corrupt_tables++;
        RccCacheQuarantineTable(cache);
        RccTableClear(&disk);
        rc = RCC_OK;
    }
    if (rc == RCC_OK)
    {
        RccTableEntry stored = *entry;
        const RccTableEntry *existing = RccTableFind(&disk, &stored.identity);
        if (existing != NULL)
            stored.collision_count = existing->collision_count;
        for (size_t i = 0; i < disk.count; i++) {
            if (memcmp(disk.entries[i].identity.key, stored.identity.key,
                        RCC_DIGEST_LEN) == 0 &&
                !RccIdentityEqual(&disk.entries[i].identity, &stored.identity)) {
                stored.collision_count++;
            }
        }
        rc = RccTableUpsert(&disk, &stored);
        if (rc == RCC_OK)
            *entry = stored;
    }
    if (rc == RCC_OK)
        RccCacheEvictToLimit(&disk, cache);
    if (rc == RCC_OK)
        rc = RccTableSave(&disk, cache->table_path);

    if (rc == RCC_OK) {
        RccTableClear(&cache->table);
        cache->table = disk;
    } else {
        RccTableClear(&disk);
    }
    RccFileLockRelease(table_lock);
    return rc;
}

static int RccCacheRemoveIdentityPersistedLocked(RccCache *cache, const RccIdentity *identity)
{
    RccFileLock *table_lock = RccFileLockAcquire(cache->table_lock_path);
    if (table_lock == NULL)
        return RCC_ELOCK;

    RccTable disk;
    RccTableInit(&disk);
    int rc = RccTableLoad(&disk, cache->table_path);
    if (rc == RCC_ECORRUPT) {
        cache->stats.corrupt_tables++;
        RccCacheQuarantineTable(cache);
        RccTableClear(&disk);
        rc = RCC_OK;
    }
    if (rc == RCC_OK) {
        const RccTableEntry *entry = RccTableFind(&disk, identity);
        if (entry != NULL) {
            RccCacheDeleteEntryArtifact(cache, entry);
            (void)RccTableRemove(&disk, identity);
            rc = RccTableSave(&disk, cache->table_path);
        }
    }
    if (rc == RCC_OK) {
        RccTableClear(&cache->table);
        cache->table = disk;
    } else {
        RccTableClear(&disk);
    }
    RccFileLockRelease(table_lock);
    return rc;
}

RccCache *RccCacheOpen(const RccCacheConfig *config)
{
    if (config == NULL || config->cache_dir == NULL || config->cache_dir[0] == '\0')
        return NULL;

    RccCache *cache = calloc(1, sizeof(*cache));
    if (cache == NULL)
        return NULL;
    cache->clock = RccNowNs;
    cache->ttl_ns = (config->ttl_seconds != 0 ? config->ttl_seconds : RCC_DEFAULT_TTL_SECONDS) *
                    1000000000ULL;
    cache->max_entries = config->max_entries != 0 ? config->max_entries : RCC_DEFAULT_MAX_ENTRIES;

    if (pthread_mutex_init(&cache->mutex, NULL) != 0 ||
        pthread_cond_init(&cache->condition, NULL) != 0) {
        free(cache);
        return NULL;
    }

    cache->directory = strdup(config->cache_dir);
    cache->table_path = RccJoinPath(cache->directory, RCC_TABLE_FILENAME);
    cache->table_lock_path = RccJoinPath(cache->directory, RCC_LOCK_FILENAME);
    cache->artifact_directory = RccJoinPath(cache->directory, RCC_ARTIFACT_DIRNAME);
    cache->key_lock_directory = RccJoinPath(cache->directory, RCC_KEY_LOCK_DIRNAME);
    if (cache->directory == NULL || cache->table_path == NULL ||
        cache->table_lock_path == NULL || cache->artifact_directory == NULL ||
        cache->key_lock_directory == NULL) {
        RccCacheClose(cache);
        return NULL;
    }

    if (RccMakeDirectoryP(cache->directory) != RCC_OK ||
        RccMakeDirectoryP(cache->artifact_directory) != RCC_OK ||
        RccMakeDirectoryP(cache->key_lock_directory) != RCC_OK) {
        RccCacheClose(cache);
        return NULL;
    }

    cache->stats.opens = 1;
    int rc = RccTableLoad(&cache->table, cache->table_path);
    if (rc == RCC_ECORRUPT) {
        cache->stats.corrupt_tables++;
        RccCacheQuarantineTable(cache);
        RccTableClear(&cache->table);
    } else if (rc != RCC_OK) {
        RccCacheClose(cache);
        return NULL;
    }

    (void)RccCachePrune(cache);
    return cache;
}

void RccCacheClose(RccCache *cache)
{
    if (cache == NULL)
        return;
    RccBuildJob *job = cache->jobs;
    while (job != NULL) {
        RccBuildJob *next = job->next;
        free(job);
        job = next;
    }
    RccTableClear(&cache->table);
    free(cache->directory);
    free(cache->table_path);
    free(cache->table_lock_path);
    free(cache->artifact_directory);
    free(cache->key_lock_directory);
    pthread_mutex_destroy(&cache->mutex);
    pthread_cond_destroy(&cache->condition);
    free(cache);
}

void RccCacheSetClock(RccCache *cache, RccClockFn clock)
{
    if (cache != NULL)
        cache->clock = clock != NULL ? clock : RccNowNs;
}

int RccCacheGetStats(RccCache *cache, RccCacheStats *stats)
{
    if (cache == NULL || stats == NULL)
        return RCC_EINVAL;
    pthread_mutex_lock(&cache->mutex);
    *stats = cache->stats;
    pthread_mutex_unlock(&cache->mutex);
    return RCC_OK;
}

static RccBuildJob *RccFindActiveJobLocked(RccCache *cache, const RccIdentity *identity)
{
    for (RccBuildJob *job = cache->jobs; job != NULL; job = job->next) {
        if (!job->done && RccIdentityEqual(&job->identity, identity))
            return job;
    }
    return NULL;
}

static int RccFillResultFromEntryLocked(RccCache *cache, const RccTableEntry *entry,
        RccBuildResult *result, enum RccOutcome outcome)
{
    RccBuffer artifact = {0};
    int rc = RccCacheReadEntryArtifact(cache, entry, &artifact);
    if (rc != RCC_OK)
        return rc;
    result->outcome = outcome;
    result->identity = entry->identity;
    result->artifact = artifact;
    result->created_ns = entry->created_ns;
    result->expires_ns = entry->expires_ns;
    result->collision_count = entry->collision_count;
    return RCC_OK;
}

int RccCacheLookup(RccCache *cache, const RccIdentity *identity, RccBuildResult *result)
{
    if (cache == NULL || identity == NULL || result == NULL)
        return RCC_EINVAL;
    memset(result, 0, sizeof(*result));
    result->identity = *identity;

    pthread_mutex_lock(&cache->mutex);
    (void)RccCacheReloadTableLocked(cache, NULL);
    uint64_t now = RccCacheNow(cache);
    const RccTableEntry *entry = RccTableFind(&cache->table, identity);
    if (entry == NULL || now >= entry->expires_ns) {
        if (entry != NULL)
            cache->stats.expired++;
        pthread_mutex_unlock(&cache->mutex);
        return RCC_OK;
    }

    int rc = RccFillResultFromEntryLocked(cache, entry, result, RCC_HIT);
    if (rc == RCC_ECORRUPT) {
        cache->stats.corrupt_artifacts++;
        (void)RccCacheRemoveIdentityPersistedLocked(cache, identity);
        result->outcome = RCC_MISS;
        rc = RCC_OK;
    } else if (rc == RCC_OK) {
        cache->stats.hits++;
    }
    pthread_mutex_unlock(&cache->mutex);
    return rc;
}

static int RccStoreArtifactEntry(RccCache *cache, const RccIdentity *identity,
        const uint8_t *data, size_t size, uint64_t ttl_ns, RccTableEntry *entry_out)
{
    char *artifact_path = NULL;
    char artifact_name[RCC_MAX_NAME_LEN];
    int rc = RccCacheArtifactPath(cache, identity, &artifact_path, artifact_name);
    if (rc != RCC_OK)
        return rc;

    rc = RccWriteFileAtomic(artifact_path, data, size);
    if (rc != RCC_OK) {
        free(artifact_path);
        return rc;
    }

    RccTableEntry entry;
    memset(&entry, 0, sizeof(entry));
    entry.identity = *identity;
    snprintf(entry.artifact_name, sizeof(entry.artifact_name), "%s", artifact_name);
    RccSha256Buffer(data, size, entry.artifact_sha256);
    entry.artifact_size = size;
    entry.created_ns = RccCacheNow(cache);
    entry.ttl_ns = ttl_ns;
    if (ttl_ns > UINT64_MAX - entry.created_ns)
        entry.expires_ns = UINT64_MAX;
    else
        entry.expires_ns = entry.created_ns + ttl_ns;

    pthread_mutex_lock(&cache->mutex);
    rc = RccCachePersistEntryLocked(cache, &entry);
    if (rc == RCC_OK) {
        cache->stats.published++;
        if (entry_out != NULL)
            *entry_out = entry;
    }
    pthread_mutex_unlock(&cache->mutex);

    free(artifact_path);
    return rc;
}

int RccCachePublish(RccCache *cache, const RccIdentity *identity, const RccBuffer *artifact,
        uint64_t ttl_seconds, RccBuildResult *result)
{
    if (cache == NULL || identity == NULL || artifact == NULL || result == NULL ||
        (artifact->data == NULL && artifact->size != 0))
        return RCC_EINVAL;
    memset(result, 0, sizeof(*result));
    result->identity = *identity;
    uint64_t ttl_ns = (ttl_seconds != 0 ? ttl_seconds : cache->ttl_ns / 1000000000ULL) *
                      1000000000ULL;

    RccTableEntry stored;
    int rc = RccStoreArtifactEntry(cache, identity, artifact->data, artifact->size, ttl_ns,
            &stored);
    if (rc != RCC_OK)
        return rc;

    result->outcome = RCC_REBUILT;
    result->created_ns = stored.created_ns;
    result->expires_ns = stored.expires_ns;
    result->collision_count = stored.collision_count;
    RccBuffer copy = {0};
    copy.size = artifact->size;
    if (artifact->size > 0) {
        copy.data = malloc(artifact->size);
        if (copy.data == NULL)
            return RCC_ENOMEM;
        memcpy(copy.data, artifact->data, artifact->size);
    }
    result->artifact = copy;
    return RCC_OK;
}

int RccCacheInvalidate(RccCache *cache, const RccIdentity *identity)
{
    if (cache == NULL || identity == NULL)
        return RCC_EINVAL;
    pthread_mutex_lock(&cache->mutex);
    int rc = RccCacheRemoveIdentityPersistedLocked(cache, identity);
    pthread_mutex_unlock(&cache->mutex);
    return rc;
}

int RccCachePrune(RccCache *cache)
{
    if (cache == NULL)
        return RCC_EINVAL;
    pthread_mutex_lock(&cache->mutex);
    RccFileLock *table_lock = RccFileLockAcquire(cache->table_lock_path);
    if (table_lock == NULL) {
        pthread_mutex_unlock(&cache->mutex);
        return RCC_ELOCK;
    }

    RccTable disk;
    RccTableInit(&disk);
    int rc = RccTableLoad(&disk, cache->table_path);
    if (rc == RCC_ECORRUPT) {
        cache->stats.corrupt_tables++;
        RccCacheQuarantineTable(cache);
        RccTableClear(&disk);
        rc = RCC_OK;
    }
    uint64_t now = RccCacheNow(cache);
    if (rc == RCC_OK) {
        for (size_t i = 0; i < disk.count; ) {
            if (now >= disk.entries[i].expires_ns) {
                cache->stats.expired++;
                RccCacheDeleteEntryArtifact(cache, &disk.entries[i]);
                (void)RccTableRemove(&disk, &disk.entries[i].identity);
            } else {
                i++;
            }
        }
        rc = RccTableSave(&disk, cache->table_path);
    }
    if (rc == RCC_OK) {
        RccTableClear(&cache->table);
        cache->table = disk;
    } else {
        RccTableClear(&disk);
    }
    RccFileLockRelease(table_lock);
    pthread_mutex_unlock(&cache->mutex);
    return rc;
}

static void RccJobFinishLocked(RccCache *cache, RccBuildJob *job, int result)
{
    job->done = true;
    job->result = result;
    pthread_cond_broadcast(&cache->condition);
}

int RccCacheGetOrBuild(RccCache *cache, const RccKey *key, RccCompileCallback compile,
        void *user_data, RccBuildResult *result)
{
    if (cache == NULL || key == NULL || compile == NULL || result == NULL)
        return RCC_EINVAL;
    memset(result, 0, sizeof(*result));

    uint64_t fingerprint_start = RccCacheNow(cache);
    RccIdentity identity;
    int rc = RccRulesetIdentityCompute(key, &identity);
    result->fingerprint_ns = RccCacheNow(cache) - fingerprint_start;
    if (rc != RCC_OK)
        return rc;
    result->identity = identity;

    pthread_mutex_lock(&cache->mutex);
    (void)RccCacheReloadTableLocked(cache, NULL);
    uint64_t now = RccCacheNow(cache);
    const RccTableEntry *entry = RccTableFind(&cache->table, &identity);
    if (entry != NULL && now < entry->expires_ns) {
        rc = RccFillResultFromEntryLocked(cache, entry, result, RCC_HIT);
        if (rc == RCC_OK) {
            cache->stats.hits++;
            pthread_mutex_unlock(&cache->mutex);
            return RCC_OK;
        }
        cache->stats.corrupt_artifacts++;
        (void)RccCacheRemoveIdentityPersistedLocked(cache, &identity);
    } else if (entry != NULL) {
        cache->stats.expired++;
        (void)RccCacheRemoveIdentityPersistedLocked(cache, &identity);
    } else if (RccTableFindByKey(&cache->table, identity.key) != NULL) {
        cache->stats.collisions++;
    }

    RccBuildJob *job = RccFindActiveJobLocked(cache, &identity);
    if (job != NULL) {
        while (!job->done)
            pthread_cond_wait(&cache->condition, &cache->mutex);
        int job_result = job->result;
        if (job_result != RCC_OK) {
            pthread_mutex_unlock(&cache->mutex);
            return job_result;
        }
        (void)RccCacheReloadTableLocked(cache, NULL);
        entry = RccTableFind(&cache->table, &identity);
        if (entry != NULL) {
            rc = RccFillResultFromEntryLocked(cache, entry, result, RCC_WAIT_HIT);
            if (rc == RCC_OK) {
                cache->stats.wait_hits++;
                pthread_mutex_unlock(&cache->mutex);
                return RCC_OK;
            }
            cache->stats.corrupt_artifacts++;
        }
        pthread_mutex_unlock(&cache->mutex);
        return RCC_EIO;
    }

    job = calloc(1, sizeof(*job));
    if (job == NULL) {
        pthread_mutex_unlock(&cache->mutex);
        return RCC_ENOMEM;
    }
    job->identity = identity;
    job->result = RCC_EIO;
    job->next = cache->jobs;
    cache->jobs = job;
    pthread_mutex_unlock(&cache->mutex);

    char *key_lock_path = RccCacheKeyLockPath(cache, identity.key);
    RccFileLock *key_lock = key_lock_path != NULL ? RccFileLockAcquire(key_lock_path) : NULL;
    free(key_lock_path);
    if (key_lock == NULL) {
        pthread_mutex_lock(&cache->mutex);
        RccJobFinishLocked(cache, job, RCC_ELOCK);
        pthread_mutex_unlock(&cache->mutex);
        return RCC_ELOCK;
    }

    pthread_mutex_lock(&cache->mutex);
    (void)RccCacheReloadTableLocked(cache, NULL);
    now = RccCacheNow(cache);
    entry = RccTableFind(&cache->table, &identity);
    if (entry != NULL && now < entry->expires_ns) {
        rc = RccFillResultFromEntryLocked(cache, entry, result, RCC_WAIT_HIT);
        if (rc == RCC_OK) {
            cache->stats.wait_hits++;
            RccJobFinishLocked(cache, job, RCC_OK);
            pthread_mutex_unlock(&cache->mutex);
            RccFileLockRelease(key_lock);
            return RCC_OK;
        }
        cache->stats.corrupt_artifacts++;
        (void)RccCacheRemoveIdentityPersistedLocked(cache, &identity);
    }
    pthread_mutex_unlock(&cache->mutex);

    RccBuffer compiled = {0};
    int compile_rc = compile(user_data, key, &compiled);
    if (compile_rc != RCC_OK) {
        cache->stats.compile_failures++;
        pthread_mutex_lock(&cache->mutex);
        RccJobFinishLocked(cache, job, RCC_ECOMPILE);
        pthread_mutex_unlock(&cache->mutex);
        RccFileLockRelease(key_lock);
        return RCC_ECOMPILE;
    }
    if (compiled.data == NULL && compiled.size != 0) {
        RccBufferFree(&compiled);
        pthread_mutex_lock(&cache->mutex);
        RccJobFinishLocked(cache, job, RCC_ECOMPILE);
        pthread_mutex_unlock(&cache->mutex);
        RccFileLockRelease(key_lock);
        return RCC_ECOMPILE;
    }

    RccTableEntry entry_to_publish;
    rc = RccStoreArtifactEntry(cache, &identity, compiled.data, compiled.size, cache->ttl_ns,
            &entry_to_publish);
    if (rc != RCC_OK) {
        RccBufferFree(&compiled);
        pthread_mutex_lock(&cache->mutex);
        RccJobFinishLocked(cache, job, rc);
        pthread_mutex_unlock(&cache->mutex);
        RccFileLockRelease(key_lock);
        return rc;
    }

    result->outcome = RCC_REBUILT;
    result->artifact = compiled;
    result->created_ns = entry_to_publish.created_ns;
    result->expires_ns = entry_to_publish.expires_ns;
    result->collision_count = entry_to_publish.collision_count;

    pthread_mutex_lock(&cache->mutex);
    cache->stats.rebuilds++;
    RccJobFinishLocked(cache, job, RCC_OK);
    pthread_mutex_unlock(&cache->mutex);
    RccFileLockRelease(key_lock);
    return RCC_OK;
}

#ifdef UNITTESTS
#include "tests/rule-compile-cache.c"
#endif
