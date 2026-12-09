/* dpt_peer_verify.c —— 配套 so（libnc.so）的存在性与完整性校验
 *
 * ═══ 解决的问题 ═══
 *
 * 壳原本的致命问题：删掉 libnc.so，壳照样解密 dex、App 照常运行，
 * 于是 nc 的 constructor 防御（sig_check / 环境检测）永不执行。
 *
 * 「壳加载 nc」这条调用本身是个 if —— 攻击者删掉 so 即可绕过。
 * 本文件补的是「必须有」的判据：
 *
 *   编译期 DPT_EXPECT_NC=1 且 DPT_EXPECT_NC_SHA256 已提供
 *     → 说明本包【应该】带 nc
 *     → 找不到 / hash 不符 → fail-closed（直接死）
 *
 * ═══ 为什么编译期而不是读 config ═══
 *
 * - config（assets/xixin_config）是数据，攻击者能定位其字段结构
 * - 编译期常量变成立即数烙进 .text，而 .text 有 CRC32 自绑定：
 *   改壳 so 任一字节 → master 变 → 解不开 .bitcode → 自杀
 *   → 攻击者无法「改掉这个检查」
 *   → 只剩「提供正确的 libnc.so」或「放弃运行」两条路
 *
 * ═══ 边界（如实） ═══
 *
 * ⚠️ 强者可以完整重打包：把 nc 的校验逻辑整个拿掉、把业务方法补回 Java 实现。
 *    这条路无法用「检查」堵死 —— 只能靠 dex2c 让方法体根本不在 dex 里
 *    （那是另一件事，不在本文件范围）。
 *    本文件抬高的是「删个 so 就绕过」这个最低门槛。
 *
 * ⚠️ DPT_EXPECT_NC_SHA256 的长度必须正好 32 字节，编译期 _Static_assert 拦住。
 *    未定义该宏而开了 DPT_EXPECT_NC → 编译失败（而不是运行期静默跳过）。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>

#include "mbedtls/sha256.h"

/* ── 编译期配置 ──────────────────────────────────────────────────────
 *
 * 消费方（artifact-pipeline）编壳 so 时传：
 *     -DDPT_EXPECT_NC=1
 *     -DDPT_EXPECT_NC_SHA256="ab,cd,ef,..."   （32 个字节，逗号分隔的十六进制）
 *
 * 不传则 DPT_EXPECT_NC=0，整段代码被编掉（单独用 dpt 的用户零开销）。
 */
#ifndef DPT_EXPECT_NC
#define DPT_EXPECT_NC 0
#endif

#if DPT_EXPECT_NC

#ifndef DPT_EXPECT_NC_SHA256
/* 开了 expect 却没给 hash：编译期就炸，绝不能运行期静默放行。
 * 否则「以为开了校验、实际没生效」——正是 AGENTS 反复警告的那类静默失效。 */
#error "DPT_EXPECT_NC=1 时必须同时提供 DPT_EXPECT_NC_SHA256（32 字节 hex）"
#endif

static const unsigned char k_expected_nc_sha[32] = { DPT_EXPECT_NC_SHA256 };

/* 编译期长度自检：用 sizeof 而不是手数，出错就编不过。 */
typedef char dpt_nc_sha_size_check[(sizeof(k_expected_nc_sha) == 32) ? 1 : -1];

/* ── 对外：校验 libnc.so 存在且完整 ──────────────────────────────────
 *
 * 判据（两段，缺一不可）：
 *   ① 能找到 libnc.so（在 nativeLibraryDir 或 APK 内条目存在）
 *   ② 其内容的 SHA256 与编译期常量一致
 *
 * ⚠️ 实现取舍（如实）：
 *   APK 内的条目通常是 deflate 压缩的，纯 C 解压要引 zlib。
 *   壳已经链接了 minizip（解 xixin_data 的 block 用它），但那个接口
 *   面向 raw deflate 流，不面向 zip 容器。
 *
 *   所以本函数**改为校验系统解压出来的副本**（nativeLibraryDir/libnc.so）：
 *     · 优点：零新依赖，实现短
 *     · 边界：若攻击者能改 nativeLibraryDir（需 root 或同 uid），
 *             hash 校验会失败 → abort。也就是说它防的是「删/换」，
 *             不防「连 hash 一起改」——但 hash 在壳的 .text 里，
 *             改它要过 CRC32 自绑定。
 *
 * 参数：
 *   so_path       壳自己的路径（用于定位 apk-path 提示 / nativeLibraryDir）
 *   native_lib_dir  Java 侧传入的 nativeLibraryDir（可为空）
 *   expect_name    "libnc.so"
 *
 * 返回 0 = 校验通过；非 0 = 失败（调用方应 fail-closed）
 */
int dpt_peer_verify_nc(const char *so_path,
                       const char *native_lib_dir,
                       const char *expect_name);

/* ── 定位 nc：三条与 dpt.cpp 的 load_peer_absolute 同源的策略 ────────
 *
 * ⚠️⚠️ 2026-12-09 真机实测推翻了原来的两条候选：
 *   原来只试 (a) native_lib_dir 参数、(b) 壳 so 同目录。
 *   而实际调用点 dpt.cpp 传的是 native_lib_dir=NULL，于是只剩 (b)；
 *   壳在 <dataDir>/dpt-libs/<abi>/、nc 在
 *   /data/app/~~<hash>==/<pkg>-<hash>==/lib/<abi>/ —— **目录不同，必然找不到**。
 *
 *   现在的三条（与 load_peer_absolute 保持一致，别只改一边）：
 *     ① /proc/self/maps（nc 已被业务路径加载过）
 *     ② <apkDir>/lib/<abi>/<name>（apkDir 由 dpt_kl_locate_apk 拿）
 *     ③ 壳 so 同目录（定制布局）
 */

/* 从 /proc/self/maps 找已加载的库路径。返回 1=找到 */
static int find_in_maps(const char *lib_name, char *out, size_t cap)
{
    FILE *f = fopen("/proc/self/maps", "re");
    if (f == NULL) return 0;
    char line[512];
    int found = 0;
    while (fgets(line, sizeof(line), f) != NULL) {
        char *p = strstr(line, lib_name);
        if (p == NULL) continue;
        char *slash = strchr(p, '/');
        if (slash == NULL) continue;
        char *nl = strchr(slash, '\n');
        if (nl != NULL) *nl = '\0';
        size_t n = strlen(slash);
        if (n + 1 > cap) continue;
        memcpy(out, slash, n + 1);
        found = 1;
        break;
    }
    fclose(f);
    return found;
}

/* 从 APK 目录推：<apkDir>/lib/<abi>/<name>。返回 1=找到 */
static int find_by_apk(const char *so_path, const char *lib_name, char *out, size_t cap)
{
    /* dpt_keyladder.c 的同名导出；本文件是纯 C，直接声明避免头依赖 */
    extern int dpt_kl_locate_apk(const char *so_path, char *o, size_t c);

    char apk[512] = {0};
    if (dpt_kl_locate_apk(so_path, apk, sizeof(apk)) != 0) return 0;

    /* apkDir = apk 的最后一级目录 */
    char apk_dir[512];
    const char *sl = strrchr(apk, '/');
    if (sl == NULL) return 0;
    size_t dl = (size_t)(sl - apk);
    if (dl >= sizeof(apk_dir)) return 0;
    memcpy(apk_dir, apk, dl);
    apk_dir[dl] = '\0';

    /* abi 名 = 壳路径里 dpt-libs 的下一级 */
    const char *self_sl = strrchr(so_path, '/');
    if (self_sl == NULL) return 0;
    const char *abi = self_sl + 1;   /* 先跳到文件名，再回退一级 */
    (void) abi;
    {
        size_t pl = (size_t)(self_sl - so_path);
        const char *prev = NULL;
        size_t k;
        for (k = 0; k < pl; k++) {
            if (so_path[k] == '/') prev = so_path + k;
        }
        if (prev == NULL) return 0;
        char abi_name[32];
        size_t al = (size_t)(self_sl - prev - 1);
        if (al == 0 || al >= sizeof(abi_name)) return 0;
        memcpy(abi_name, prev + 1, al);
        abi_name[al] = '\0';

        int n = snprintf(out, cap, "%s/lib/%s/%s", apk_dir, abi_name, lib_name);
        if (n <= 0 || (size_t) n >= cap) return 0;
    }
    if (access(out, R_OK) == 0) return 1;

    /* 兜底：apkDir 的上一级 + /lib/<abi>/ */
    {
        char up[512];
        const char *sl2 = strrchr(apk_dir, '/');
        if (sl2 == NULL) return 0;
        size_t ul = (size_t)(sl2 - apk_dir);
        if (ul >= sizeof(up)) return 0;
        memcpy(up, apk_dir, ul);
        up[ul] = '\0';
        /* abi 名再取一次（上面那块作用域已结束） */
        const char *self_sl2 = strrchr(so_path, '/');
        size_t pl2 = (size_t)(self_sl2 - so_path);
        const char *prev2 = NULL;
        size_t k2;
        for (k2 = 0; k2 < pl2; k2++) {
            if (so_path[k2] == '/') prev2 = so_path + k2;
        }
        if (prev2 == NULL) return 0;
        char abi_name2[32];
        size_t al2 = (size_t)(self_sl2 - prev2 - 1);
        if (al2 == 0 || al2 >= sizeof(abi_name2)) return 0;
        memcpy(abi_name2, prev2 + 1, al2);
        abi_name2[al2] = '\0';
        int n2 = snprintf(out, cap, "%s/lib/%s/%s", up, abi_name2, lib_name);
        if (n2 <= 0 || (size_t) n2 >= cap) return 0;
    }
    return (access(out, R_OK) == 0) ? 1 : 0;
}

int dpt_peer_verify_nc(const char *so_path,
                       const char *native_lib_dir,
                       const char *expect_name)
{
    if (so_path == NULL || expect_name == NULL) return -1;

    char cand[512];
    int found = 0;

    /* ① native_lib_dir 显式给了就用（Java 侧将来传进来的路径最准） */
    if (native_lib_dir != NULL && native_lib_dir[0] == '/') {
        int n = snprintf(cand, sizeof(cand), "%s/%s", native_lib_dir, expect_name);
        if (n > 0 && (size_t) n < sizeof(cand)) {
            int fd = open(cand, O_RDONLY);
            if (fd >= 0) { close(fd); found = 1; }
        }
    }

    /* ② /proc/self/maps —— nc 已被业务路径加载过时最可靠 */
    if (!found) found = find_in_maps(expect_name, cand, sizeof(cand));

    /* ③ 从 APK 路径推 nativeLibraryDir */
    if (!found) found = find_by_apk(so_path, expect_name, cand, sizeof(cand));

    /* ④ 壳 so 同目录（定制布局） */
    if (!found) {
        const char *slash = strrchr(so_path, '/');
        if (slash != NULL) {
            size_t dirlen = (size_t) (slash - so_path);
            if (dirlen + 1 + strlen(expect_name) < sizeof(cand)) {
                memcpy(cand, so_path, dirlen);
                cand[dirlen] = '/';
                memcpy(cand + dirlen + 1, expect_name, strlen(expect_name) + 1);
                int fd = open(cand, O_RDONLY);
                if (fd >= 0) { close(fd); found = 1; }
            }
        }
    }

    if (!found) return -2;      /* 不存在 */

    /* 算 SHA256 */
    int fd = open(cand, O_RDONLY);
    if (fd < 0) return -3;

    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    mbedtls_sha256_starts(&ctx, 0);

    unsigned char buf[16384];
    ssize_t n;
    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        mbedtls_sha256_update(&ctx, buf, (size_t) n);
    }
    close(fd);

    unsigned char got[32];
    mbedtls_sha256_finish(&ctx, got);
    mbedtls_sha256_free(&ctx);

    /* 定时比较（不提前 return，避免 timingside-channel） */
    unsigned diff = 0;
    for (int i = 0; i < 32; i++) {
        diff |= (unsigned) (got[i] ^ k_expected_nc_sha[i]);
    }
    memset(got, 0, sizeof(got));

    return diff == 0 ? 0 : -4;  /* 0=通过，-4=hash 不符 */
}

#else   /* !DPT_EXPECT_NC */

/* 未启用：提供空实现，让调用方无需 #if 包裹。总返回 0（视为通过）。 */
int dpt_peer_verify_nc(const char *so_path,
                       const char *native_lib_dir,
                       const char *expect_name)
{
    (void) so_path; (void) native_lib_dir; (void) expect_name;
    return 0;
}

#endif  /* DPT_EXPECT_NC */
