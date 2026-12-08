#define _GNU_SOURCE
#include "phoenix_elf.h"

#include <android/log.h>
#include <errno.h>
#include <fcntl.h>
#include <jni.h>
#include <link.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define TAG "PhoenixModule"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, TAG, __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, TAG, __VA_ARGS__)

static pthread_mutex_t g_mutex = PTHREAD_MUTEX_INITIALIZER;
static phoenix_patch_plan_t g_plan;
static int g_has_plan = 0;
static uintptr_t g_patched_base = 0;
static int g_watcher_started = 0;
static char g_cache_dir[512] = {0};
static char g_cache_path[512] = {0};
static char g_last_failed_path[512] = {0};
static long long g_last_failed_mtime = -1;
static long long g_last_failed_size = -1;
static char g_last_unavail_name[512] = {0};

static const char *basename_of(const char *path) {
    if (!path) return "";
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

static int path_has_basename(const char *path, const char *base) {
    if (!path || !base || !base[0]) return 0;
    return strcmp(basename_of(path), base) == 0;
}

static int load_plan_from_cache(const char *path, phoenix_patch_plan_t *out) {
    if (!path || !path[0]) return -1;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;

    phoenix_patch_plan_t tmp;
    ssize_t n = read(fd, &tmp, sizeof(tmp));
    close(fd);
    if (n != (ssize_t)sizeof(tmp)) return -1;
    if (tmp.magic != PHOENIX_PLAN_MAGIC || tmp.version != PHOENIX_PLAN_VERSION) return -1;
    if (tmp.access_len == 0 || tmp.access_len > PHOENIX_MAX_CODE_LEN) return -1;
    if (tmp.staff_len > PHOENIX_MAX_CODE_LEN) return -1;

    *out = tmp;
    return 0;
}

static void save_plan_to_cache(const char *path, const phoenix_patch_plan_t *plan) {
    if (!path || !path[0]) return;
    char tmp_path[1100];
    int written_len = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", path);
    if (written_len <= 0 || (size_t)written_len >= sizeof(tmp_path)) return;

    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return;

    ssize_t written = write(fd, plan, sizeof(*plan));
    close(fd);
    if (written == (ssize_t)sizeof(*plan)) {
        rename(tmp_path, path);
    } else {
        unlink(tmp_path);
    }
}

static int resolve_plan_from_file_range(
    const char *path,
    int64_t offset,
    int64_t size,
    phoenix_patch_plan_t *out
) {
    if (!path || !path[0] || offset < 0) return -1;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        LOGE("open(%s) failed: %s", path, strerror(errno));
        return -1;
    }

    if (size <= 0) {
        struct stat st;
        if (fstat(fd, &st) != 0 || st.st_size <= offset) {
            close(fd);
            return -1;
        }
        size = st.st_size - offset;
    }

    long ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0) ps = 4096;
    int64_t aligned_off = offset & ~((int64_t)ps - 1);
    size_t delta = (size_t)(offset - aligned_off);
    size_t map_len = (size_t)size + delta;

    void *map = mmap(NULL, map_len, PROT_READ, MAP_PRIVATE, fd, (off_t)aligned_off);
    close(fd);
    if (map == MAP_FAILED) {
        LOGE("mmap(%s, off=%lld, len=%lld) failed: %s",
             path, (long long)offset, (long long)size, strerror(errno));
        return -1;
    }

    char err[256] = {0};
    int rc = phoenix_resolve_elf((const uint8_t *)map + delta, (size_t)size, out, err, sizeof(err));
    munmap(map, map_len);

    if (rc != 0) {
        LOGE("phoenix_resolve_elf(%s) failed: %s", path, err);
        return -1;
    }

    LOGI("resolved ELF (%s): target=%s access=0x%llx (%u bytes), is_staff=0x%llx (%u bytes, tag=+0x%x, val=+0x%x)",
         path,
         out->target_lib[0] ? out->target_lib : basename_of(path),
         (unsigned long long)out->access_va, out->access_len,
         (unsigned long long)out->staff_va, out->staff_len,
         out->staff_tag_off, out->staff_val_off);
    return 0;
}

static int write_code(
    const char *name,
    uint8_t *t,
    const uint8_t *expect,
    size_t elen,
    const uint8_t *code,
    size_t clen
) {
    if (memcmp(t, code, clen) == 0) {
        LOGI("patch %s: already applied at %p", name, (void *)t);
        return 0;
    }
    if (elen > 0 && memcmp(t, expect, elen) != 0) {
        LOGE("patch %s: unexpected prologue bytes at %p, skipped", name, (void *)t);
        return -1;
    }

    size_t ps = (size_t)sysconf(_SC_PAGESIZE);
    if (ps == 0) ps = 4096;
    uintptr_t page = (uintptr_t)t & ~(ps - 1);
    size_t span = (((uintptr_t)t + clen - page) + ps - 1) & ~(ps - 1);
    if (span < ps * 2) span = ps * 2;

    if (mprotect((void *)page, span, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        LOGE("patch %s: mprotect failed at %p: %s", name, (void *)page, strerror(errno));
        return -1;
    }
    memcpy(t, code, clen);
    __builtin___clear_cache((char *)t, (char *)t + clen);
    mprotect((void *)page, span, PROT_READ | PROT_EXEC);
    LOGI("patch %s: applied at %p (%zu bytes)", name, (void *)t, clen);
    return 0;
}

#define MAX_DL_SEGS 16

typedef struct {
    const char *exact_path;
    const char *target_basename;
    uintptr_t   base;
    char        name[512];
    struct {
        uint64_t vaddr;
        uint64_t memsz;
    } segs[MAX_DL_SEGS];
    int         num_segs;
} dl_match_t;

static int addr_in_match(const dl_match_t *m, uint64_t va, size_t len) {
    for (int i = 0; i < m->num_segs; i++) {
        uint64_t s = m->segs[i].vaddr;
        uint64_t e = s + m->segs[i].memsz;
        if (va >= s && len <= (size_t)(e - va)) return 1;
    }
    return 0;
}

static int find_host_lib_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    if (!info->dlpi_name || !info->dlpi_addr) return 0;

    dl_match_t *m = (dl_match_t *)data;
    int matched = 0;

    if (m->exact_path && m->exact_path[0]) {
        if (strcmp(info->dlpi_name, m->exact_path) == 0 ||
            (m->target_basename && m->target_basename[0] &&
             path_has_basename(info->dlpi_name, m->target_basename))) {
            matched = 1;
        }
    } else if (m->target_basename && m->target_basename[0]) {
        matched = path_has_basename(info->dlpi_name, m->target_basename);
    }

    if (!matched) return 0;

    m->base = (uintptr_t)info->dlpi_addr;
    snprintf(m->name, sizeof(m->name), "%s", info->dlpi_name);
    m->num_segs = 0;
    for (ElfW(Half) i = 0; i < info->dlpi_phnum && m->num_segs < MAX_DL_SEGS; i++) {
        if (info->dlpi_phdr[i].p_type == PT_LOAD && (info->dlpi_phdr[i].p_flags & PF_R) != 0) {
            m->segs[m->num_segs].vaddr = (uint64_t)info->dlpi_phdr[i].p_vaddr;
            m->segs[m->num_segs].memsz = (uint64_t)info->dlpi_phdr[i].p_memsz;
            m->num_segs++;
        }
    }
    return 1;
}

static void find_guest_lib(const char *loaded_path, dl_match_t *m) {
    if (loaded_path && loaded_path[0]) {
        memset(m, 0, sizeof(*m));
        m->exact_path = loaded_path;
        m->target_basename = basename_of(loaded_path);
        dl_iterate_phdr(find_host_lib_cb, m);
        return;
    }

    if (g_has_plan && g_plan.target_lib[0]) {
        memset(m, 0, sizeof(*m));
        m->target_basename = g_plan.target_lib;
        dl_iterate_phdr(find_host_lib_cb, m);
        return;
    }

    memset(m, 0, sizeof(*m));
    m->target_basename = "libapp.so";
    dl_iterate_phdr(find_host_lib_cb, m);
    if (m->base) return;

    memset(m, 0, sizeof(*m));
    m->target_basename = "liblibdiscord_wasm_host.so";
    dl_iterate_phdr(find_host_lib_cb, m);
}

static int plan_matches_loaded(const phoenix_patch_plan_t *plan, const dl_match_t *m) {
    if (!plan || !m->base) return 0;
    if (plan->target_lib[0] && !path_has_basename(m->name, plan->target_lib)) {
        return 0;
    }

    size_t acc_span = plan->access_len > plan->access_exp_len ? plan->access_len : plan->access_exp_len;
    if (!addr_in_match(m, plan->access_va, acc_span)) return 0;

    const uint8_t *acc_ptr = (const uint8_t *)(m->base + (uintptr_t)plan->access_va);
    int acc_already = (memcmp(acc_ptr, plan->access_code, plan->access_len) == 0);
    int acc_expect = (plan->access_exp_len == 0 ||
                      memcmp(acc_ptr, plan->access_expect, plan->access_exp_len) == 0);
    if (!acc_already && !acc_expect) return 0;

    if (plan->staff_len > 0) {
        size_t st_span = plan->staff_len > plan->staff_exp_len ? plan->staff_len : plan->staff_exp_len;
        if (!addr_in_match(m, plan->staff_va, st_span)) return 0;
        const uint8_t *st_ptr = (const uint8_t *)(m->base + (uintptr_t)plan->staff_va);
        int st_already = (memcmp(st_ptr, plan->staff_code, plan->staff_len) == 0);
        int st_expect = (plan->staff_exp_len == 0 ||
                         memcmp(st_ptr, plan->staff_expect, plan->staff_exp_len) == 0);
        if (!st_already && !st_expect) return 0;
    }

    return 1;
}

static int try_apply_patch_locked(const char *loaded_path) {
    dl_match_t m;
    find_guest_lib(loaded_path, &m);
    if (!m.base) return 0;

    if (g_patched_base != 0 && m.base == g_patched_base) return 1;

    int matches = g_has_plan && plan_matches_loaded(&g_plan, &m);
    if (g_has_plan && !matches && strcmp(g_last_unavail_name, m.name) != 0) {
        LOGW("cached patch plan did not match loaded %s (base=%p), attempting disk re-resolve",
             m.name, (void *)m.base);
    }

    if (!matches) {
        const char *disk_path = NULL;
        if (loaded_path && loaded_path[0] && !strstr(loaded_path, "!/")) {
            disk_path = loaded_path;
        } else if (m.name[0] && !strstr(m.name, "!/")) {
            disk_path = m.name;
        }

        if (disk_path) {
            struct stat st;
            if (stat(disk_path, &st) == 0) {
                long long mtime = (long long)st.st_mtime;
                long long fsize = (long long)st.st_size;
                int same_failed = (strcmp(disk_path, g_last_failed_path) == 0 &&
                                   mtime == g_last_failed_mtime &&
                                   fsize == g_last_failed_size);
                if (!same_failed || (loaded_path && loaded_path[0])) {
                    char runtime_cache[1024] = {0};
                    const char *bname = basename_of(disk_path);
                    if (g_cache_dir[0]) {
                        snprintf(runtime_cache, sizeof(runtime_cache),
                                 "%s/patch_plan_v%u_%s_%lld_%lld.bin",
                                 g_cache_dir, (unsigned)PHOENIX_PLAN_VERSION, bname, mtime, fsize);
                    }

                    phoenix_patch_plan_t new_plan;
                    memset(&new_plan, 0, sizeof(new_plan));
                    int loaded = (runtime_cache[0] && load_plan_from_cache(runtime_cache, &new_plan) == 0);
                    if (!loaded && resolve_plan_from_file_range(disk_path, 0, 0, &new_plan) == 0) {
                        snprintf(new_plan.target_lib, sizeof(new_plan.target_lib), "%s", bname);
                        if (runtime_cache[0]) {
                            save_plan_to_cache(runtime_cache, &new_plan);
                        }
                        loaded = 1;
                    }

                    if (loaded) {
                        if (!new_plan.target_lib[0]) {
                            snprintf(new_plan.target_lib, sizeof(new_plan.target_lib), "%s", bname);
                        }
                        g_plan = new_plan;
                        g_has_plan = 1;
                        g_last_failed_path[0] = '\0';
                        matches = plan_matches_loaded(&g_plan, &m);
                    } else {
                        snprintf(g_last_failed_path, sizeof(g_last_failed_path), "%s", disk_path);
                        g_last_failed_mtime = mtime;
                        g_last_failed_size = fsize;
                    }
                }
            }
        }
    }

    if (!g_has_plan || !matches) {
        if (strcmp(g_last_unavail_name, m.name) != 0) {
            snprintf(g_last_unavail_name, sizeof(g_last_unavail_name), "%s", m.name);
            LOGE("%s loaded at %p, but matching patch plan is unavailable", m.name, (void *)m.base);
        }
        return 0;
    }

    uint8_t *base = (uint8_t *)m.base;
    int rc1 = write_code(
        "access",
        base + g_plan.access_va,
        g_plan.access_expect,
        g_plan.access_exp_len,
        g_plan.access_code,
        g_plan.access_len
    );
    int rc2 = 0;
    if (g_plan.staff_len > 0) {
        rc2 = write_code(
            "is_staff",
            base + g_plan.staff_va,
            g_plan.staff_expect,
            g_plan.staff_exp_len,
            g_plan.staff_code,
            g_plan.staff_len
        );
    } else {
        LOGW("patch is_staff: skipped (unavailable in plan)");
    }

    if (rc1 == 0 && rc2 == 0) {
        g_patched_base = m.base;
        LOGI("all Phoenix native patches applied (%s, base=%p)", m.name, (void *)base);
        return 1;
    }
    return 0;
}

static void *watcher_thread(void *unused) {
    (void)unused;
    for (int i = 0; i < 60000; i++) {
        pthread_mutex_lock(&g_mutex);
        int done = (g_patched_base != 0) || try_apply_patch_locked(NULL);
        pthread_mutex_unlock(&g_mutex);
        if (done) return NULL;
        usleep(2000);
    }
    LOGI("watcher finished without patching target library (normal if running non-Phoenix client)");
    return NULL;
}

static void ensure_watcher_started_locked(void) {
    if (g_patched_base == 0 && !g_watcher_started) {
        g_watcher_started = 1;
        pthread_t th;
        if (pthread_create(&th, NULL, watcher_thread, NULL) == 0) {
            pthread_detach(th);
        }
    }
}

JNIEXPORT jboolean JNICALL
Java_io_github_ikafly144_phoenix_xposed_tweaks_PhoenixNative_nativeInit(
    JNIEnv *env,
    jclass clazz,
    jstring jCacheDir,
    jstring jCachePath,
    jstring jTargetLib,
    jstring jElfPath,
    jlong elfOffset,
    jlong elfSize
) {
    (void)clazz;
    const char *cache_dir = jCacheDir ? (*env)->GetStringUTFChars(env, jCacheDir, NULL) : NULL;
    const char *cache_path = jCachePath ? (*env)->GetStringUTFChars(env, jCachePath, NULL) : NULL;
    const char *target_lib = jTargetLib ? (*env)->GetStringUTFChars(env, jTargetLib, NULL) : NULL;
    const char *elf_path = jElfPath ? (*env)->GetStringUTFChars(env, jElfPath, NULL) : NULL;

    pthread_mutex_lock(&g_mutex);

    if (cache_dir && cache_dir[0]) {
        snprintf(g_cache_dir, sizeof(g_cache_dir), "%s", cache_dir);
    }
    if (cache_path && cache_path[0]) {
        snprintf(g_cache_path, sizeof(g_cache_path), "%s", cache_path);
    }

    if (!g_has_plan && cache_path && load_plan_from_cache(cache_path, &g_plan) == 0) {
        if (!g_plan.target_lib[0] && target_lib && target_lib[0]) {
            snprintf(g_plan.target_lib, sizeof(g_plan.target_lib), "%s", target_lib);
        }
        g_has_plan = 1;
        LOGI("loaded patch plan from cache (%s): access=0x%llx, is_staff=0x%llx (%u bytes)",
             g_plan.target_lib,
             (unsigned long long)g_plan.access_va,
             (unsigned long long)g_plan.staff_va,
             g_plan.staff_len);
    }

    if (!g_has_plan && elf_path && elf_path[0]) {
        phoenix_patch_plan_t tmp_plan;
        memset(&tmp_plan, 0, sizeof(tmp_plan));
        if (resolve_plan_from_file_range(elf_path, (int64_t)elfOffset, (int64_t)elfSize, &tmp_plan) == 0) {
            if (target_lib && target_lib[0]) {
                snprintf(tmp_plan.target_lib, sizeof(tmp_plan.target_lib), "%s", target_lib);
            } else {
                snprintf(tmp_plan.target_lib, sizeof(tmp_plan.target_lib), "%s", basename_of(elf_path));
            }
            g_plan = tmp_plan;
            g_has_plan = 1;
            if (cache_path && cache_path[0]) {
                save_plan_to_cache(cache_path, &g_plan);
            }
        }
    }

    int ok = g_has_plan;
    if (ok) {
        try_apply_patch_locked(NULL);
        ensure_watcher_started_locked();
    }

    pthread_mutex_unlock(&g_mutex);

    if (cache_dir) (*env)->ReleaseStringUTFChars(env, jCacheDir, cache_dir);
    if (cache_path) (*env)->ReleaseStringUTFChars(env, jCachePath, cache_path);
    if (target_lib) (*env)->ReleaseStringUTFChars(env, jTargetLib, target_lib);
    if (elf_path) (*env)->ReleaseStringUTFChars(env, jElfPath, elf_path);
    return ok ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT void JNICALL
Java_io_github_ikafly144_phoenix_xposed_tweaks_PhoenixNative_nativeStartWatcher(
    JNIEnv *env,
    jclass clazz,
    jstring jCacheDir
) {
    (void)clazz;
    const char *cache_dir = jCacheDir ? (*env)->GetStringUTFChars(env, jCacheDir, NULL) : NULL;

    pthread_mutex_lock(&g_mutex);
    if (cache_dir && cache_dir[0]) {
        snprintf(g_cache_dir, sizeof(g_cache_dir), "%s", cache_dir);
    }
    try_apply_patch_locked(NULL);
    ensure_watcher_started_locked();
    pthread_mutex_unlock(&g_mutex);

    if (cache_dir) (*env)->ReleaseStringUTFChars(env, jCacheDir, cache_dir);
}

JNIEXPORT jboolean JNICALL
Java_io_github_ikafly144_phoenix_xposed_tweaks_PhoenixNative_nativeOnLibraryLoaded(
    JNIEnv *env,
    jclass clazz,
    jstring jLoadedPath
) {
    (void)clazz;
    const char *loaded_path = jLoadedPath ? (*env)->GetStringUTFChars(env, jLoadedPath, NULL) : NULL;

    pthread_mutex_lock(&g_mutex);
    int applied = try_apply_patch_locked(loaded_path);
    pthread_mutex_unlock(&g_mutex);

    if (loaded_path) (*env)->ReleaseStringUTFChars(env, jLoadedPath, loaded_path);
    return applied ? JNI_TRUE : JNI_FALSE;
}
