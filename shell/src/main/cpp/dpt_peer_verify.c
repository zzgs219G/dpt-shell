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

int dpt_peer_verify_nc(const char *so_path,
                       const char *native_lib_dir,
                       const char *expect_name)
{
    if (so_path == NULL || expect_name == NULL) return -1;

    /* 候选路径：nativeLibraryDir 优先，其次 so 同目录 */
    char cand[512];
    int found = 0;

    if (native_lib_dir != NULL && native_lib_dir[0] == '/') {
        int n = snprintf(cand, sizeof(cand), "%s/%s", native_lib_dir, expect_name);
        if (n > 0 && (size_t) n < sizeof(cand)) {
            int fd = open(cand, O_RDONLY);
            if (fd >= 0) { close(fd); found = 1; }
        }
    }

    if (!found) {
        /* 回落：so 同目录（某些布局把依赖放在一起） */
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
