//
// dpt_keyladder.c —— 密钥派生链实现（段密钥 / 配置+载荷）
// 契约与输入来源见 docs/交接文档-v1.3.2.md §2。改公式必须两侧同改。
//
// 设计依据见 dpt_keyladder.h。这里只写实现要点与踩过的坑。
//
// ⚠️ master 的来处（本文件最核心的一处）：
//   master = SHA256( COMPILE_SEED || CRC32(.text) || "dpt-kl-v1" )
//   · COMPILE_SEED：编译期由 Gradle/CMake 注入，一次构建一把；
//   · CRC32(.text)：运行期解析自身 so 的 ELF 段表，读文件里的 .text 字节；
//   · "dpt-kl-v1"：版本串。
//
//   为什么不让 master 单纯等于 COMPILE_SEED：
//     .rodata 可读，攻击者 od 一下就有。混入 CRC32(.text) 后，
//     改 .text 任一字节 → master 变 → 段密钥变 → 解出乱码（patch 即自毁）。
//
//   为什么不读 /proc/self/maps 后按内存页算 CRC：
//     打包侧加密的是文件里的 .text 字节，两侧必须以【同一份文件字节】算，
//     否则 mprotect/重定位后的内存页可能与文件字节不一致。
//

#include "dpt_keyladder.h"

#include <stdio.h>   /* snprintf */
#include <stdlib.h>   /* getenv */
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>

#include "mbedtls/sha256.h"
#include "mbedtls/hkdf.h"
#include "dpt_cert.h"

/* ⚠️ 不能用 common/dpt_log.h：那个头是 C++ 专用（含 <cstring> 和 inline
 * 函数），本文件是纯 C，include 会编译失败。这里只订一个最小的错误日志宏，
 * 与 ELOG 语义一致（release 也保留），tag 与全局一致便于 logcat 过滤。
 *
 * __ANDROID__ 守卫：宿主对拍测试（tests/test_keyladder_ossl.c，用 OpenSSL
 * 在 PC/Termux 上跑）没有 android/log.h 与 __android_log_print，不守卫会
 * 链接失败 —— 而宿主对拍正是本派生链唯一的可执行验证手段，不能因为加了
 * 日志就把这条路堵死。 */
/* 宿主对拍（tests/test_keyladder_ossl.c）编译时用 -DDPT_KL_HOST_TEST 显式
 * 关掉日志：Termux 上 clang 也会定义 __ANDROID__ / __ANDROID_API__，靠环境
 * 宏判断不可靠，所以用测试自己声明的开关。 */
#ifdef DPT_KL_HOST_TEST
#define KL_ELOG(...) do { (void) 0; } while (0)
#else
#include <android/log.h>
/* 日志前缀："dpt_native [kl]"。不用自研链的内部叫法做前缀 —— 那会以明文
 * 串出现在产物里。这里只保留中性缩写，且不参与任何算法。 */
#define KL_TAG_A "dpt_na"
#define KL_TAG_B "tive"
#define KL_TAG (KL_TAG_A KL_TAG_B)
#define KL_ELOG(...) \
    __android_log_print(ANDROID_LOG_ERROR, KL_TAG, "[kl] " __VA_ARGS__)
#endif

/* 构建期随机种子。
 *
 * ══ 2026-12-08：支持【运行期注入】（静态库形态必需）═══════════════
 *
 * 原来只有编译期一条路（CMake 传 -DDPT_KL_SEED，烧进 .a/.so）。
 * 那样壳一旦编成 .a 分发给消费方，seed 就固定在全世界的包里 ——
 * 等于所有 App 共享一把锁，正是本注释原本警告的情形。
 *
 * 现在两条路，优先级：运行期注入 > 编译期常量 > 全 0 哨兵。
 *
 * 运行期来源（三选一，取第一个非 0 的）：
 *   ① 环境变量 DPT_KL_SEED_RUNTIME（16 位 hex）
 *      ⚠️ 只在【构建/打包工具】里用，不进 APK —— 壳运行期读它没意义
 *      （App 进程里没有这个 env），所以生产路径走 ②。
 *   ② 文件 <shell_files>/keyladder-seed.txt
 *      打包期由 Gradle 写，运行期壳从同一目录读 —— 这是现成机制
 *      （dpt.jar 与壳 so 本就从同一目录读 build-key）。
 *   ③ 编译期 DPT_KL_SEED（未注入时为 0）
 *
 * ⚠️ 静态库形态下消费方【必须】走 ② 或 ③：一个 .a 被多个 App 链接，
 *    每个 App 的 seed 必须不同，所以只能在链接后注入，不能在 .a 里定死。
 *
 * 安全边界（如实）：② 的 seed 文件不进 APK（Gradle 写完就没），
 * 所以攻击者拿不到；但 ③ 的编译期常量【会】被 -Oz 常量传播到
 * .text 立即数 —— 与 DPT_KL_SEED 原先的问题相同，故 ② 优先。
 */
#ifndef DPT_KL_SEED
#define DPT_KL_SEED 0x0000000000000000ULL
#endif

/* 运行期 seed 缓存：0 = 还没解析过。首次用后不再查。 */
static uint64_t g_runtime_seed = 0;
static int g_runtime_seed_resolved = 0;

/* so 路径（供 seed 文件定位用）。由 kl_set_seed_source 在首次派生前设入。 */
static char g_seed_so_path[256];

static int kl_parse_hex16(const char *s, uint64_t *out);

/* 从 so 同目录的 keyladder-seed.txt 读 seed（生产路径）。
 *
 * 为什么放在 so 旁边而不是 assets：
 *   Gradle 打包时把 keyladder-seed.txt 写在 executable/shell-files/，
 *   与 dpt.jar 同级；壳 so 也是从那个目录被解包到 dataDir 的。
 *   运行期 dataDir/shell-files/keyladder-seed.txt 就在 so 的上级目录。
 *   本函数从 so_path 回溯到 shell-files/ 再拼文件名。
 *
 * ⚠️ 拿不到就返回 -1，让上层 fail-closed —— 绝不按 0 继续。
 */
static int kl_seed_from_file(const char *so_path, uint64_t *out);
static int g_seed_from_master_ctx;   /* 仅为让两个 forward declare 相邻，无实际用途 */

/* 取本次构建的 seed。返回 0 表示拿到了非 0 值。
 *
 * 优先级：② 文件 > ① 环境变量 > ③ 编译期常量
 * （文件在 so 同目录，是 .a 形态下每个 App 各自注入的唯一途径）
 */
static int kl_get_seed(uint64_t *out)
{
    if (!g_runtime_seed_resolved) {
        g_runtime_seed_resolved = 1;
        uint64_t v = 0;

        /* ② 文件（生产路径）：由调用方通过 kl_set_seed_source 提供 so 路径 */
        if (g_seed_so_path[0] != 0
                && kl_seed_from_file(g_seed_so_path, &v) == 0 && v != 0) {
            g_runtime_seed = v;
        }

        /* ① 环境变量（打包工具用；App 进程内通常不存在） */
        if (g_runtime_seed == 0) {
            const char *env = getenv("DPT_KL_SEED_RUNTIME");
            if (env != NULL && kl_parse_hex16(env, &v) == 0 && v != 0) {
                g_runtime_seed = v;
            }
        }
    }
    if (g_runtime_seed != 0) {
        *out = g_runtime_seed;
        return 0;
    }
    /* ③ 编译期常量兜底 */
    if (DPT_KL_SEED != 0) {
        *out = (uint64_t) DPT_KL_SEED;
        return 0;
    }
    *out = 0;
    return -1;
}

/* 从 so 同目录（或上级 shell-files/）读 keyladder-seed.txt。
 *
 * 查找顺序：
 *   ① <so 所在目录>/keyladder-seed.txt
 *   ② <so 所在目录>/../keyladder-seed.txt        （dataDir/shell-files/libs/<abi>/ 的场合）
 *   ③ <so 所在目录>/../shell-files/keyladder-seed.txt
 *
 * 为什么三处都试：壳被解包到哪层目录取决于 dpt.jar 的实现，
 * 写死一个路径会在别的布局下静默失效（拿不到 seed → abort → 闪退，
 * 且症状不指向 seed）。
 *
 * ⚠️ 只读 16 字节，不读整文件（防超长文件）。
 */
static int kl_seed_from_file(const char *so_path, uint64_t *out)
{
    if (so_path == NULL || out == NULL) return -1;

    char dir[256];
    size_t n = strlen(so_path);
    if (n == 0 || n >= sizeof(dir)) return -1;
    memcpy(dir, so_path, n + 1);

    /* 砍掉最后一段（so 文件名） */
    char *slash = strrchr(dir, '/');
    if (slash == NULL) return -1;
    *slash = '\0';

    const char *suffixes[] = {
        "/keyladder-seed.txt",
        "/../keyladder-seed.txt",
        "/../shell-files/keyladder-seed.txt",
    };

    for (size_t i = 0; i < sizeof(suffixes) / sizeof(suffixes[0]); i++) {
        char path[512];
        int w = snprintf(path, sizeof(path), "%s%s", dir, suffixes[i]);
        if (w <= 0 || (size_t) w >= sizeof(path)) continue;

        int fd = open(path, O_RDONLY);
        if (fd < 0) continue;

        char buf[32];
        ssize_t rd = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (rd <= 0) continue;
        buf[rd] = '\0';

        uint64_t v = 0;
        if (kl_parse_hex16(buf, &v) == 0 && v != 0) {
            *out = v;
            return 0;
        }
    }
    return -1;
}

/* 从 16 位 hex 解析（大小写都认）。成功返回 0。 */
static int kl_parse_hex16(const char *s, uint64_t *out)
{
    if (s == NULL || out == NULL) return -1;
    while (*s == ' ' || *s == '\t') s++;
    uint64_t v = 0;
    int n = 0;
    for (; n < 16; n++) {
        char c = s[n];
        int d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
        else return -1;
        v = (v << 4) | (uint64_t) d;
    }
    *out = v;
    return 0;
}

/* ── 派生常量：密文存放 + 运行期异或还原 ─────────────────────────────
 *
 * 为什么不用字符串字面量：C 标准要求相邻字面量在【编译期】拼接，
 * 产物里仍是完整的一份明文。故改为位置相关掩码的密文表 + volatile 取值
 * —— volatile 必需，否则优化器做常量传播会把明文算回 .rodata。
 */
#define KL_MASK_N 32

static void kl_dec(const unsigned char *enc, const unsigned char *mask,
                   char *out, size_t n, size_t cap) {
    if (cap <= n) { if (cap) out[0] = 0; return; }
    const volatile unsigned char *e = enc;
    const volatile unsigned char *k = mask;
    for (size_t i = 0; i < n; i++) {
        out[i] = (char) (e[i] ^ k[i]);
    }
    out[n] = 0;
}

/* "dpt-sec-v1" */
static const unsigned char KL_ENC_SEC[] = { 0x75, 0x72, 0xcf, 0x51, 0xf6, 0x73, 0x0c, 0xfd, 0x0f, 0x9b };
static const unsigned char KL_MSK_SEC[] = { 0x11, 0x02, 0xbb, 0x7c, 0x85, 0x16, 0x6f, 0xd0, 0x79, 0xaa };

/* "dpt-cfg-v1" */
static const unsigned char KL_ENC_CFG[] = { 0x75, 0x72, 0xcf, 0x51, 0xe6, 0x70, 0x08, 0xfd, 0x0f, 0x9b };
static const unsigned char KL_MSK_CFG[] = { 0x11, 0x02, 0xbb, 0x7c, 0x85, 0x16, 0x6f, 0xd0, 0x79, 0xaa };

/* "dpt-kl-v1" */
static const unsigned char KL_ENC_KL[] = { 0x75, 0x72, 0xcf, 0x51, 0xee, 0x7a, 0x42, 0xa6, 0x48 };
static const unsigned char KL_MSK_KL[] = { 0x11, 0x02, 0xbb, 0x7c, 0x85, 0x16, 0x6f, 0xd0, 0x79 };

/* "dpt-cfg-master" */
static const unsigned char KL_ENC_CFGM[] = { 0x75, 0x72, 0xcf, 0x51, 0xe6, 0x70, 0x08, 0xfd, 0x14, 0xcb, 0xd0, 0xd0, 0x88, 0xcc };
static const unsigned char KL_MSK_CFGM[] = { 0x11, 0x02, 0xbb, 0x7c, 0x85, 0x16, 0x6f, 0xd0, 0x79, 0xaa, 0xa3, 0xa4, 0xed, 0xbe };

const char *dpt_kl_info_prefix(char *out, size_t cap) {
    kl_dec(KL_ENC_SEC, KL_MSK_SEC, out, DPT_KL_INFO_LEN, cap);
    return out;
}
const char *dpt_kl_config_info_prefix(char *out, size_t cap) {
    kl_dec(KL_ENC_CFG, KL_MSK_CFG, out, DPT_KL_CONFIG_INFO_LEN, cap);
    return out;
}
const char *dpt_kl_master_bid(char *out, size_t cap) {
    kl_dec(KL_ENC_KL, KL_MSK_KL, out, DPT_KL_MASTER_BID_LEN, cap);
    return out;
}
const char *dpt_kl_config_master_bid(char *out, size_t cap) {
    kl_dec(KL_ENC_CFGM, KL_MSK_CFGM, out, DPT_KL_CONFIG_MASTER_BID_LEN, cap);
    return out;
}



/* .text 的 CRC32 输入。
 *
 * ⚠️ 不要用 __start__text / __stop__text：实测本仓库产物里这两个 weak 符号
 * 不存在（本地 executable 的 arm64 so readelf 无符号），会让 CRC 退化为 0，
 * 而打包侧 Java 读的是真正 .text 段 → 两侧 key 不同 → init_array abort。
 * 所以这里与打包侧同源：直接解析运行期 so 文件的 ELF 段表，读 .text 字节。
 */

/* ── CRC32（硬件优先）──────────────────────────────────────────────
 *
 * 与 env_check.c 同款探测：arm64 有 CRC32 扩展就用指令，否则走表驱动。
 * 为什么不用 mbedtls 的 CRC：env_check 已经实现并真机验证过同一套
 * （HWCAP 探测 + 表驱动回退 + 相同测试向量 cbf43926），复用它比新写稳。
 * 这里用文件内 static 副本，避免为了一个 CRC 去依赖 risk 模块。
 */
static uint32_t kl_crc32_table[256];
static int kl_crc32_table_ready = 0;

static void kl_crc32_init_table(void) {
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int k = 0; k < 8; k++) {
            c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
        }
        kl_crc32_table[i] = c;
    }
    kl_crc32_table_ready = 1;
}

/* ⚠️ target("crc") 必须挂在【独立的函数】上，不能挂在语句或局部量上。
 *    -march 只到 armv8-a 基线时 CRC32 扩展默认关闭，这个属性按函数粒度
 *    打开它，不影响同文件其他代码（也不会让整文件要求 crc）。
 *    漏了它 clang 报 "instruction requires: crc"（本机实测）。 */
#if defined(__aarch64__)
__attribute__((target("crc")))
static uint32_t kl_crc32_crc32x(const uint8_t *buf, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    size_t i = 0;
    for (; i + 8 <= len; i += 8) {
        uint64_t v = 0;
        for (int b = 0; b < 8; b++) v |= (uint64_t) buf[i + b] << (b * 8);
        __asm__ volatile("crc32x %w0, %w0, %x1" : "+r"(crc) : "r"(v));
    }
    for (; i < len; i++) {
        __asm__ volatile("crc32b %w0, %w0, %w1" : "+r"(crc) : "r"((uint32_t) buf[i]));
    }
    return ~crc;
}
#endif

/* 硬件/表驱动的统一 CRC32。
 *
 * armv7 分支刻意只走表：CI 实测 kl_crc32_hw 的 armv7 内联汇编没挂
 * target("crc") 会直接 "instruction requires: crc" 编译失败；而且运行期
 * kl_have_hw_crc() 在 armv7 恒为 0，这段汇编本来就不会被执行。 */
static uint32_t kl_crc32_hw(const uint8_t *buf, size_t len) {
#if defined(__aarch64__)
    return kl_crc32_crc32x(buf, len);
#else
    if (!kl_crc32_table_ready) kl_crc32_init_table();
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        crc = kl_crc32_table[(crc ^ buf[i]) & 0xFF] ^ (crc >> 8);
    }
    return ~crc;
#endif
}

/* 运行期探测硬件 CRC32 是否可用。
 *
 * 为什么用 weak 声明而不是 #include <sys/auxv.h>：
 *   · Android NDK 的 sys/auxv.h 在不同 API level 下可见性不一致
 *     （API 18+ 才有，部分精简 sysroot 直接缺），include 会编不过；
 *   · bytehook（external/bhook/bh_dl.c:43）在同代码库已验证这个写法：
 *     extern weak 声明，符号缺失时为 NULL，判空即可。 */
extern __attribute__((weak)) unsigned long int getauxval(unsigned long int);

/* AT_HWCAP 与 HWCAP_CRC32 的值取自 Linux uapi/auxvec.h。这里不 include
 * <sys/auxv.h>：NDK 各 API level 对该头的可见性不一致，而这两个值是
 * ABI 固定的（不会随内核版本变），自己定义最稳。 */
#ifndef AT_HWCAP
#define AT_HWCAP 16
#endif
#ifndef HWCAP_CRC32
#define HWCAP_CRC32 (1UL << 7)
#endif

static int kl_have_hw_crc(void) {
#if defined(__aarch64__)
    static int cached = -1;
    if (cached >= 0) return cached;
    if (getauxval == NULL) { cached = 0; return 0; }
    /* aarch64: HWCAP_CRC32 = bit 7（Linux uapi/auxvec.h） */
    cached = (getauxval(AT_HWCAP) & (1UL << 7)) ? 1 : 0;
    return cached;
#else
    /* armv7 / x86 / 宿主：一律表驱动。armv7 的 CRC32 需要 HWCAP2_CRC32，
     * 且要靠 getauxval(AT_HWCAP2) —— 为边际收益承担 SIGILL 风险不值得。 */
    return 0;
#endif
}

static uint32_t kl_crc32(const uint8_t *buf, size_t len) {
    if (kl_have_hw_crc()) return kl_crc32_hw(buf, len);
    if (!kl_crc32_table_ready) kl_crc32_init_table();
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        crc = kl_crc32_table[(crc ^ buf[i]) & 0xFF] ^ (crc >> 8);
    }
    return ~crc;
}

/* ── 从运行期 so 文件解析 .text 段（与打包侧 SoSectionLocker 完全同源）────
 *
 * 为什么不能dladdr后直接取地址：
 *   打包侧加密的是文件里的 .text 字节；运行期要解同一把 key，必须对
 *   【同一份文件字节】算 CRC，而不是对进程映射后的内存页算（mprotect /
 *   重定位后字节可能不同）。
 * 为什么不用 __start__text / __stop__text：
 *   实测产物里这两个 weak 符号不存在（readelf 无符号），C 侧会退化成 crc=0，
 *   与 Java 侧真实 .text CRC 不一致。
 */
typedef struct {
    uint64_t shoff;    /* ELF 头 e_shoff */
    uint16_t shentsize;
    uint16_t shnum;
    uint16_t shstrndx;
} kl_elf_sh_info;

static uint16_t kl_rd16(const uint8_t *p) {
    return (uint16_t) ((uint16_t) p[0] | ((uint16_t) p[1] << 8));
}
static uint32_t kl_rd32(const uint8_t *p) {
    return (uint32_t) ((uint32_t) p[0] | ((uint32_t) p[1] << 8)
                       | ((uint32_t) p[2] << 16) | ((uint32_t) p[3] << 24));
}
static uint64_t kl_rd64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

static int kl_read_elf_header(int fd, kl_elf_sh_info *out) {
    uint8_t eh[64];
    ssize_t n = pread(fd, eh, sizeof(eh), 0);
    if (n != (ssize_t) sizeof(eh)) return -1;
    if (eh[0] != 0x7f || eh[1] != 'E' || eh[2] != 'L' || eh[3] != 'F') return -1;

    /* 只处理本仓库产物：ELFDATA2LSB（小端），ELFCLASS32/64。 */
    if (eh[5] != 1) return -1;
    if (eh[4] != 1 && eh[4] != 2) return -1;
    int is64 = (eh[4] == 2);

    if (is64) {
        if (sizeof(eh) < 0x40) return -1;
        out->shoff = kl_rd64(eh + 0x28);
        out->shentsize = kl_rd16(eh + 0x3A);
        out->shnum = kl_rd16(eh + 0x3C);
        out->shstrndx = kl_rd16(eh + 0x3E);
    } else {
        if (sizeof(eh) < 0x34) return -1;
        out->shoff = kl_rd32(eh + 0x20);
        out->shentsize = kl_rd16(eh + 0x2E);
        out->shnum = kl_rd16(eh + 0x30);
        out->shstrndx = kl_rd16(eh + 0x32);
    }

    if (out->shoff == 0 || out->shnum == 0 || out->shentsize < 40 ||
        out->shstrndx >= out->shnum) {
        return -1;
    }
    return 0;
}

/* 从 ELF 里找 .text 的 [offset, size)。失败返回负，成功返回 0。 */
static int kl_find_text_section(int fd, uint64_t *offset_out, uint64_t *size_out) {
    kl_elf_sh_info sh;
    if (kl_read_elf_header(fd, &sh) != 0) return -1;

    /* .shstrtab 自身也是段表项。取它的文件 offset（不是 sh_addr，可能为 0）。 */
    uint8_t strtab_hdr[64];
    if (sh.shentsize > sizeof(strtab_hdr)) return -1;
    off_t strtab_hdr_off = (off_t) (sh.shoff + (uint64_t) sh.shstrndx * sh.shentsize);
    if (pread(fd, strtab_hdr, sh.shentsize, strtab_hdr_off) != (ssize_t) sh.shentsize) return -1;

    int is64 = 1; /* header 里再来一次，避免把 eh 传得到处都是 */
    {
        uint8_t eh[64];
        if (pread(fd, eh, sizeof(eh), 0) != (ssize_t) sizeof(eh)) return -1;
        is64 = (eh[4] == 2);
    }

    uint64_t strtab_off;
    uint64_t strtab_size;
    if (is64) {
        strtab_off = kl_rd64(strtab_hdr + 0x18);
        strtab_size = kl_rd64(strtab_hdr + 0x20);
    } else {
        strtab_off = kl_rd32(strtab_hdr + 0x10);
        strtab_size = kl_rd32(strtab_hdr + 0x14);
    }
    if (strtab_off == 0 || strtab_size == 0 || strtab_size > (1u << 20)) return -1;

    char *names = (char *) malloc(strtab_size + 1);
    if (names == NULL) return -1;
    names[strtab_size] = 0;

    uint8_t shdr[64];
    if (sh.shentsize > sizeof(shdr)) {
        free(names);
        return -1;
    }

    /* 段名表必须先完整读进来，否则 for 第一次 strcmp 读的是空 names。 */
    if (pread(fd, names, strtab_size, (off_t) strtab_off) != (ssize_t) strtab_size) {
        free(names);
        return -1;
    }

    for (uint16_t i = 0; i < sh.shnum; i++) {
        off_t hdr_off = (off_t) (sh.shoff + (uint64_t) i * sh.shentsize);
        if (pread(fd, shdr, sh.shentsize, hdr_off) != (ssize_t) sh.shentsize) {
            free(names);
            return -1;
        }

        uint32_t name_off = kl_rd32(shdr);
        if (name_off >= strtab_size) continue;
        if (strcmp(names + name_off, ".text") == 0) {
            uint64_t off, size;
            if (is64) {
                off = kl_rd64(shdr + 0x18);
                size = kl_rd64(shdr + 0x20);
            } else {
                off = kl_rd32(shdr + 0x10);
                size = kl_rd32(shdr + 0x14);
            }
            free(names);
            if (size == 0) return -1;
            *offset_out = off;
            *size_out = size;
            return 0;
        }
    }

    free(names);
    return -1;
}

/* 从 so 文件读 .text 算 CRC32。失败返回负。 */
static int kl_text_crc_from_so(const char *so_path, uint32_t *crc_out) {
    if (so_path == NULL || so_path[0] == 0 || crc_out == NULL) return -1;

    int fd = open(so_path, O_RDONLY);
    if (fd < 0) return -1;

    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }

    uint64_t off = 0, size = 0;
    if (kl_find_text_section(fd, &off, &size) != 0) {
        close(fd);
        return -1;
    }
    if (size > (uint64_t) st.st_size || off > (uint64_t) st.st_size ||
        off + size > (uint64_t) st.st_size) {
        close(fd);
        return -1;
    }

    /* .text 通常几百 KB；一次性读入再算，简单且能继续复用硬件 CRC 分支。 */
    uint8_t *text = (uint8_t *) malloc((size_t) size);
    if (text == NULL) {
        close(fd);
        return -1;
    }
    ssize_t n = pread(fd, text, (size_t) size, (off_t) off);
    if (n < 0 || (uint64_t) n != size) {
        free(text);
        close(fd);
        return -1;
    }

    *crc_out = kl_crc32(text, (size_t) size);
    free(text);
    close(fd);
    return 0;
}

/* ── master 计算 ───────────────────────────────────────────────────
 *
 * master = SHA256( SEED_8 || CRC32(.text)_4 || "dpt-kl-v1" )
 *
 * CRC32(.text) 的来源必须与打包侧 Java 一致：解析运行期 so 文件的 ELF 段表，
 * 读 .text 的【文件字节】。不能用链接期符号（实测不存在），也不能用进程
 * 内存页（mprotect/重定位后可能与文件字节不一致）。
 *
 * 返回 0 成功，-1 表示读不到 .text（此时绝不能按 crc=0 继续，否则会
 * 解出乱码，而日志还显示“derive 成功”）。
 */
static int kl_compute_master(const char *so_path, uint8_t out[DPT_KL_MASTER_LEN]) {
    /* 记下 so 路径，供 kl_get_seed 定位 keyladder-seed.txt（只设一次） */
    if (so_path != NULL && g_seed_so_path[0] == 0) {
        size_t n = strlen(so_path);
        if (n > 0 && n < sizeof(g_seed_so_path)) {
            memcpy(g_seed_so_path, so_path, n + 1);
        }
    }
    uint64_t seed64 = 0;
    if (kl_get_seed(&seed64) != 0) {
        return -1;          /* 未注入 seed：绝不能按 0 继续（会解出乱码） */
    }
    uint8_t seed[8];
    for (int i = 0; i < 8; i++) {
        seed[i] = (uint8_t) (seed64 >> (i * 8));
    }
    seed64 = 0;

    uint32_t text_crc = 0;
    if (kl_text_crc_from_so(so_path, &text_crc) != 0) {
        return -1;
    }

    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    mbedtls_sha256_starts(&ctx, 0 /* 不是 224 */);
    mbedtls_sha256_update(&ctx, seed, sizeof(seed));
    mbedtls_sha256_update(&ctx, (const uint8_t *) &text_crc, sizeof(text_crc));
    /* 构建标识：用链接期固定的版本串。这里刻意不放运行时信息
     * （进程 ID / 时间），否则同一份 so 每次运行 key 都不同，没法解。 */
    {
        char bid[24];
        dpt_kl_master_bid(bid, sizeof(bid));
        mbedtls_sha256_update(&ctx, (const uint8_t *) bid, strlen(bid));
        memset(bid, 0, sizeof(bid));
    }
    mbedtls_sha256_finish(&ctx, out);
    mbedtls_sha256_free(&ctx);

    /* 用完即擦：seed 与 text_crc 都是 master 的组成部分 */
    memset(seed, 0, sizeof(seed));
    return 0;
}

int dpt_kl_derive_with_master(const uint8_t master[DPT_KL_MASTER_LEN],
                              const uint8_t *cert_der, size_t cert_len,
                              const char *pkg, size_t pkg_len,
                              uint8_t out[DPT_KL_KEY_LEN]) {
    if (master == NULL || cert_der == NULL || pkg == NULL || out == NULL) return -1;
    if (pkg_len == 0) return -1;
    /* 证书 DER 长度护栏：下限 16（容纳最小 ASN.1 结构）、上限 8192
     * （远超真实证书的 ~1.8KB，防畸形输入把 SHA256 拖垮）。
     * 下限取 16 而非真实证书量级：宿主对拍用 21 字节的证书前缀即可验证
     * 派生公式，门槛过高会让测试走不到真逻辑。 */
    if (cert_len < 16 || cert_len > 8192) return -2;

    /* salt = SHA256(certDER) */
    uint8_t salt[32];
    mbedtls_sha256(cert_der, cert_len, salt, 0);

    /* info = <段密钥前缀> || pkg */
    char prefix_buf[24];
    dpt_kl_info_prefix(prefix_buf, sizeof(prefix_buf));
    const size_t prefix_len = strlen(prefix_buf);
    if (pkg_len > 128) pkg_len = 128;   /* 包名不可能超过 128 */
    uint8_t info[prefix_len + 128];
    memcpy(info, prefix_buf, prefix_len);
    memcpy(info + prefix_len, pkg, pkg_len);

    int ret = mbedtls_hkdf(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
                           salt, sizeof(salt),
                           master, DPT_KL_MASTER_LEN,
                           info, prefix_len + pkg_len,
                           out, DPT_KL_KEY_LEN);

    memset(salt, 0, sizeof(salt));
    memset(info, 0, sizeof(info));
    memset(prefix_buf, 0, sizeof(prefix_buf));
    return ret == 0 ? 0 : -3;
}

/* ── 配置链 master（不含 CRC32(.text)）────────────────────────────────
 *
 * ⚠️ 为什么与段密钥的 master 不同：
 *   配置只有一份（assets/xixin_config），而 4 个 ABI 的 so 各有不同的
 *   .text CRC（实测 arm=0xf38fa79d / arm64=0xbbb30a8d / x86=0x359a023e /
 *   x86_64=0xe50120a1）。运行期在哪个 ABI 上跑就算出哪个 CRC；
 *   若 master 掺了它，同一份配置在不同 ABI 上必然解不开。
 *   段密钥没这个问题 —— 每个 ABI 的 so 各自加密自己的 .bitcode。
 *
 *   代价（如实记录）：配置链失去"改 .text 即自毁"的自绑定特性，
 *   但仍绑定 seed + 证书 + 包名，且产物里不再有任何密钥材料。
 *
 * 必须与 Java 侧 KeyLadder.computeConfigMaster() 逐字节一致。
 */


static void kl_compute_config_master(uint8_t out[DPT_KL_MASTER_LEN]) {
    uint64_t seed64 = 0;
    if (kl_get_seed(&seed64) != 0) {
        memset(out, 0, DPT_KL_MASTER_LEN);
        return;
    }
    uint8_t seed[8];
    for (int i = 0; i < 8; i++) {
        seed[i] = (uint8_t) (seed64 >> (i * 8));
    }
    seed64 = 0;
    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    mbedtls_sha256_starts(&ctx, 0);
    mbedtls_sha256_update(&ctx, seed, sizeof(seed));
    {
        char bid[24];
        dpt_kl_config_master_bid(bid, sizeof(bid));
        mbedtls_sha256_update(&ctx, (const uint8_t *) bid, strlen(bid));
        memset(bid, 0, sizeof(bid));
    }
    mbedtls_sha256_finish(&ctx, out);
    mbedtls_sha256_free(&ctx);
    memset(seed, 0, sizeof(seed));
}

/* 通用 HKDF 派生：任意 info 前缀 + 任意输出长度。
 * 与 dpt_kl_derive / dpt_kl_derive_with_master 共用同一 master 与 salt，
 * 只用 info 做域分离（"dpt-sec-v1"+pkg 给段密钥，"dpt-cfg-v1"+pkg 给配置）。 */
int dpt_kl_derive_material(const uint8_t *cert_der, size_t cert_len,
                           const char *pkg, size_t pkg_len,
                           const char *so_path,
                           const char *info_prefix,
                           uint8_t *out, size_t out_len) {
    if (cert_der == NULL || pkg == NULL || out == NULL || out_len == 0) return -1;
    if (info_prefix == NULL) return -1;
    if (pkg_len == 0) return -1;
    if (cert_len < 16 || cert_len > 8192) return -2;

    uint8_t master[DPT_KL_MASTER_LEN];
    if (kl_compute_master(so_path, master) != 0) {
        memset(master, 0, sizeof(master));
        return -4;
    }

    uint8_t salt[32];
    mbedtls_sha256(cert_der, cert_len, salt, 0);

    size_t prefix_len = strlen(info_prefix);
    if (pkg_len > 128) pkg_len = 128;
    size_t info_len = prefix_len + pkg_len;
    uint8_t *info = (uint8_t *) malloc(info_len);
    if (info == NULL) {
        memset(master, 0, sizeof(master));
        memset(salt, 0, sizeof(salt));
        return -3;
    }
    memcpy(info, info_prefix, prefix_len);
    memcpy(info + prefix_len, pkg, pkg_len);

    int ret = mbedtls_hkdf(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
                           salt, sizeof(salt),
                           master, DPT_KL_MASTER_LEN,
                           info, info_len,
                           out, out_len);

    memset(info, 0, info_len);
    free(info);
    memset(salt, 0, sizeof(salt));
    memset(master, 0, sizeof(master));
    return ret == 0 ? 0 : -3;
}

int dpt_kl_derive_config_material(const uint8_t *cert_der, size_t cert_len,
                                  const char *pkg, size_t pkg_len,
                                  const char *so_path,
                                  uint8_t out[DPT_KL_CONFIG_MATERIAL_LEN]) {
    /* so_path 保留在签名里但【不参与派生】：配置链刻意不含 CRC32(.text)，
     * 否则多 ABI 无法共用同一份配置（见 kl_compute_config_master 注释）。 */
    (void) so_path;

    if (cert_der == NULL || pkg == NULL || out == NULL) return -1;
    if (pkg_len == 0) return -1;
    if (cert_len < 16 || cert_len > 8192) return -2;

    uint8_t master[DPT_KL_MASTER_LEN];
    kl_compute_config_master(master);

    uint8_t salt[32];
    mbedtls_sha256(cert_der, cert_len, salt, 0);

    char cfg_prefix[24];
    dpt_kl_config_info_prefix(cfg_prefix, sizeof(cfg_prefix));
    size_t prefix_len = strlen(cfg_prefix);
    if (pkg_len > 128) pkg_len = 128;
    size_t info_len = prefix_len + pkg_len;
    uint8_t *info = (uint8_t *) malloc(info_len);
    if (info == NULL) {
        memset(master, 0, sizeof(master));
        memset(salt, 0, sizeof(salt));
        return -3;
    }
    memcpy(info, cfg_prefix, prefix_len);
    memcpy(info + prefix_len, pkg, pkg_len);

    int ret = mbedtls_hkdf(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
                           salt, sizeof(salt),
                           master, DPT_KL_MASTER_LEN,
                           info, info_len,
                           out, DPT_KL_CONFIG_MATERIAL_LEN);

    memset(info, 0, info_len);
    free(info);
    memset(salt, 0, sizeof(salt));
    memset(master, 0, sizeof(master));
    return ret == 0 ? 0 : -3;
}

int dpt_kl_derive(const uint8_t *cert_der, size_t cert_len,
                  const char *pkg, size_t pkg_len,
                  const char *so_path,
                  uint8_t out[DPT_KL_KEY_LEN]) {
    if (cert_der == NULL || pkg == NULL || out == NULL) return -1;
    if (pkg_len == 0) return -1;
    if (cert_len < 16 || cert_len > 8192) return -2;

    uint8_t master[DPT_KL_MASTER_LEN];
    if (kl_compute_master(so_path, master) != 0) {
        memset(master, 0, sizeof(master));
        return -4;
    }
    int r = dpt_kl_derive_with_master(master, cert_der, cert_len, pkg, pkg_len, out);
    memset(master, 0, sizeof(master));
    return r;
}
/* ── 便捷入口：给段解密用的一键派生 ─────────────────────────────────
 *
 * 调用方（dpt.cpp 的 decrypt_section）在 init_array 里跑，早于
 * JNI_OnLoad —— 那时没有 JNIEnv，也还没读 shell config。所以这个函数
 * 必须自包含：自己找 APK、算 .text CRC、提证书、读包名。
 *
 * so_path 有两个用途：① 算 CRC32(.text)；② 反推 APK 路径兜底。
 * 主 APK 来源仍是 /proc/self/maps 里含 base.apk 的行。
 */

/* 从 /proc/self/cmdline 读包名，截到首个 ':' 前。
 * 为什么截：子进程的进程名带 :remote/:push 后缀，不截则主进程通过而
 * 子进程全部 fail-closed（apk-protect-action 同款教训）。 */
static int kl_read_package(char *out, size_t cap) {
    int fd = open("/proc/self/cmdline", O_RDONLY);
    if (fd < 0) return -1;
    ssize_t n = read(fd, out, (int) cap - 1);
    close(fd);
    if (n <= 0) return -1;
    out[n] = 0;
    /* cmdline 是 NUL 分隔的 argv，第一段就是进程名/包名 */
    size_t len = 0;
    while (len < (size_t) n && out[len] != 0) len++;
    out[len] = 0;
    /* 截到首个 ':' */
    for (size_t i = 0; i < len; i++) {
        if (out[i] == ':') { out[i] = 0; len = i; break; }
    }
    return (len > 0) ? 0 : -1;
}

/* 定位自身 APK 路径。三条来源，按可靠性排序：
 *
 *   ⓪  Java 写的提示文件：<so 所在目录>/apk-path
 *      —— 这是主路径，原因见下。
 *   ① /proc/self/maps 里含 "base.apk" 的行（ART 会映射 APK）
 *   ② so 路径反推：.../lib/<abi>/xxx.so → .../base.apk
 *
 * ⚠️ 为什么 ⓪ 必须存在（真机日志实证）：
 *   `.bitcode` 解密跑在 so 的 init_array，那时：
 *     · ① maps 里还没有 base.apk（APK 尚未被 ART 映射）—— 实测
 *       "[keyladder] find apk failed"，随后 fail-closed abort；
 *     · ② 壳 so 在 dataDir/dpt-libs/<abi>/，路径里没有 "/lib/"，反推不到。
 *   而 Java 侧 FileUtils.unzipLibs() 的入参就是 sourceDir（APK 绝对路径），
 *   且必定早于 System.load，由它把路径传给 native 最可靠。
 */
#define KL_APK_HINT_NAME "apk-path"

/* Java 侧 setenv 的环境变量名（FileUtils.APK_ENV_NAME 必须一致）。
 * 环境变量优先于文件：它不经过文件系统（私有目录受 SELinux/文件模式
 * 约束，可能出现"写了但读不到"）；文件保留作兜底。 */
#define KL_APK_ENV_NAME "DPT_APK_PATH"

/* 读环境变量里的 APK 路径。返回 0 成功。 */
static int kl_read_apk_env(char *out, size_t cap) {
    if (out == NULL || cap == 0) return -1;
    const char *v = getenv(KL_APK_ENV_NAME);
    if (v == NULL || v[0] != '/') return -1;
    size_t len = strlen(v);
    if (len + 1 > cap) return -1;
    memcpy(out, v, len + 1);
    return 0;
}

/* 从 so 所在目录读 apk-path 提示文件。返回 0 成功。 */
static int kl_read_apk_hint(const char *so_path, char *out, size_t cap) {
    if (so_path == NULL || out == NULL || cap == 0) return -1;

    const char *slash = strrchr(so_path, '/');
    if (slash == NULL) return -1;
    size_t dirlen = (size_t) (slash - so_path);
    if (dirlen + 1 + sizeof(KL_APK_HINT_NAME) >= cap) return -1;

    char hint_path[512];
    if (dirlen + 1 + sizeof(KL_APK_HINT_NAME) > sizeof(hint_path)) return -1;
    memcpy(hint_path, so_path, dirlen);
    hint_path[dirlen] = '/';
    memcpy(hint_path + dirlen + 1, KL_APK_HINT_NAME, sizeof(KL_APK_HINT_NAME));

    int fd = open(hint_path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t n = read(fd, out, (int) cap - 1);
    close(fd);
    if (n <= 0) return -1;
    out[n] = 0;

    /* 去掉尾随换行/空白 */
    while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r' || out[n - 1] == ' ')) {
        out[--n] = 0;
    }
    if (n == 0 || out[0] != '/') return -1;

    /* 存在性校验：文件被删/路径失效时不要拿它去开证书 */
    int probe = open(out, O_RDONLY);
    if (probe < 0) return -1;
    close(probe);
    return 0;
}

static int kl_find_apk(const char *so_path, char *out, size_t cap) {
    /* ⓪-1 Java setenv 的环境变量（主路径：不经文件系统，必然可读） */
    if (kl_read_apk_env(out, cap) == 0) {
        return 0;
    }

    /* ⓪-2 Java 写的提示文件（兜底：环境变量不可用时） */
    if (kl_read_apk_hint(so_path, out, cap) == 0) {
        return 0;
    }

    /* ① maps */
    int fd = open("/proc/self/maps", O_RDONLY);
    if (fd >= 0) {
        char buf[4096];
        ssize_t n;
        char line[600];
        size_t ll = 0;
        while ((n = read(fd, buf, sizeof(buf))) > 0) {
            for (ssize_t i = 0; i < n; i++) {
                char c = buf[i];
                if (c == '\n') {
                    line[ll] = 0;
                    ll = 0;
                    const char *p = strstr(line, "base.apk");
                    if (p) {
                        const char *s = strchr(line, '/');
                        if (s && s <= p) {
                            size_t l = (size_t) (p - s) + 8;   /* 含 "base.apk" */
                            if (l < cap) {
                                memcpy(out, s, l);
                                out[l] = 0;
                                close(fd);
                                return 0;
                            }
                        }
                    }
                } else if (ll + 1 < sizeof(line)) {
                    line[ll++] = c;
                }
            }
        }
        close(fd);
    }

    /* ② so 路径反推 */
    if (so_path) {
        const char *lib = strstr(so_path, "/lib/");
        if (lib) {
            size_t dirlen = (size_t) (lib - so_path);
            const char *base = "/base.apk";
            size_t bl = strlen(base);
            if (dirlen + bl < cap) {
                memcpy(out, so_path, dirlen);
                memcpy(out + dirlen, base, bl + 1);
                return 0;
            }
        }
    }
    return -1;
}

int dpt_kl_derive_section_key(const char *so_path, uint8_t out[DPT_KL_KEY_LEN]) {
    if (out == NULL) return -1;

    /* 每一处失败都必须带原因出日志：调用方只有一句
     * "derive section key failed" + abort()，没有分步信息就无法判断是
     * APK 路径、包名、证书还是 .text CRC 出的问题。 */
    char apk[512] = {0};
    char pkg[256] = {0};
    if (kl_find_apk(so_path, apk, sizeof(apk)) != 0) {
        /* 失败时把三条路径各自的"为什么"都打出来。此前只打一句
         * find apk failed，无法区分是环境变量没设、hint 文件没写成、
         * 还是 maps 里没有 base.apk —— 真机排障为此多花了两轮。 */
        const char *env = getenv(KL_APK_ENV_NAME);
        (void) env;
        KL_ELOG("find apk failed: so_path=%s env(%s)=%s maps_hit=no hint_file=unreadable",
                so_path ? so_path : "(null)",
                KL_APK_ENV_NAME,
                (env != NULL && env[0] != '\0') ? env : "(unset)");
        return -1;
    }
    if (kl_read_package(pkg, sizeof(pkg)) != 0) {
        KL_ELOG("read package failed");
        return -1;
    }

    dpt_cert_t cert;
    int rc = dpt_cert_first_signer(apk, &cert);
    if (rc != 0) {
        KL_ELOG("extract cert failed rc=%d (apk=%s)", rc, apk);
        return -1;
    }

    /* CRC 单独算一遍用于诊断：dpt_kl_derive 内部还会再算一次，
     * 这里只打印，不参与派生 —— 保持一致（同一路径同一文件）。 */
    uint32_t text_crc = 0;
    int crc_rc = kl_text_crc_from_so(so_path, &text_crc);
    /* 宿主对拍会关掉 KL_ELOG，此时这些量没人用 —— 显式消警。 */
    (void) crc_rc;
    (void) text_crc;

    rc = dpt_kl_derive(cert.der, cert.der_len, pkg, strlen(pkg), so_path, out);
    KL_ELOG("apk=%s pkg=%s cert_len=%zu crc_rc=%d text_crc=0x%08x derive_rc=%d",
         apk, pkg, cert.der_len, crc_rc, text_crc, rc);
    dpt_cert_free(&cert);
    return rc;
}

int dpt_kl_locate_apk(const char *so_path, char *out, size_t cap) {
    return kl_find_apk(so_path, out, cap);
}

/* 测试专用：给定 seed 与 CRC32 算 master（绕过 __start__text 等链接期符号，
 * 宿主测试链接不到那些符号）。与 Java 侧 KeyLadder.computeMaster 对应。 */
void kl_compute_master_for_test(uint8_t out[DPT_KL_MASTER_LEN],
                                long long seed, unsigned crc) {
    uint8_t seedb[8];
    for (int i = 0; i < 8; i++) seedb[i] = (uint8_t) (seed >> (i * 8));
    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    mbedtls_sha256_starts(&ctx, 0);
    mbedtls_sha256_update(&ctx, seedb, sizeof(seedb));
    mbedtls_sha256_update(&ctx, (const uint8_t *) &crc, sizeof(crc));
    {
        char bid[24];
        dpt_kl_master_bid(bid, sizeof(bid));
        mbedtls_sha256_update(&ctx, (const uint8_t *) bid, strlen(bid));
        memset(bid, 0, sizeof(bid));
    }
    mbedtls_sha256_finish(&ctx, out);
    mbedtls_sha256_free(&ctx);
    memset(seedb, 0, sizeof(seedb));
}
