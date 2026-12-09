cmake_minimum_required(VERSION 3.31.1)

project("dpt")

# 段加密密钥派生链（自研，2026-10-26）：
#   dpt_keyladder.c 提供 HKDF 派生；dpt_cert.c 从已安装 APK 提证书 DER。
#   两者共同支撑"key 不落盘、运行期从证书派生"的段加密。
# ⚠️ 注释必须留在 set() 外面：CMake 会把它当成传入 add_library 的源文件，
#    报 `Cannot find source file: //*` -> `No SOURCES given to target`。
set(DPT_NATIVE_SOURCE
        # 顶掉 libc++abi 的 demangler（98,660 B，见该文件头注释）。
        # 放第一位：保证本 .o 先于静态库被处理，强符号优先生效。
        dpt_demangle_stub.c
        dpt.cpp
        dpt_hook.cpp
        dpt_jni.cpp
        dpt_util.cpp
        dpt_risk.cpp
        dpt_crypto.cpp
        rc4/rc4.c
        common/dpt_string.c
        dex/dex_file.cpp
        dex/MultiDexCode.cpp
        reflect/dalvik_system_BaseDexClassLoader.cpp
        reflect/dalvik_system_DexPathList.cpp
        reflect/java_io_File.cpp
        reflect/java_util_ArrayList.cpp
        reflect/java_lang_Class.cpp
        reflect/android_app_ActivityThread.cpp
        reflect/android_content_pm_ApplicationInfo.cpp
        reflect/android_app_Application.cpp
        reflect/android_app_LoadedApk.cpp
        reflect/android_app_ContextImpl.cpp
        dpt_keyladder.c
        dpt_cert.c
        # 配套 so（libnc.so）的存在性+SHA256 校验（2026-12-08）。
        # 未定义 DPT_EXPECT_NC 时整段被 #if 编掉，零开销。
        dpt_peer_verify.c
        )

set(MZ_LZMA OFF CACHE BOOL "" FORCE)
set(MZ_ZSTD OFF CACHE BOOL "" FORCE)
set(MZ_OPENSSL OFF CACHE BOOL "" FORCE)

set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)

# ── mbedtls 最小配置（2026-11-10）──────────────────────────────────────
# 上游默认 config 开 142 个模块（TLS/X509/RSA/11 条椭圆曲线/bignum/DRBG…），
# 壳只用 5 个：SHA-256、MD/HMAC、HKDF、AES-CBC、ChaCha20。
# 用 -DMBEDTLS_CONFIG_FILE 整体替换默认 config（而不是逐个 #undef），
# 默认文件因此完全不参与编译。
#
# ══ 优化级别必须是【全局】的，且要在所有 add_subdirectory 之前 ══════
#
# ⚠️⚠️ 2026-12-09 实测（这是第三方库体积的唯一根因）：
#   -Oz 原来设在 add_subdirectory(external/mbedtls) / minizip-ng / Dobby
#   【之后】，而 CMAKE_C_FLAGS 是在 add_subdirectory 被调用时才被各子项目
#   继承的 —— 所以 mbedtls / Dobby / bytehook / minizip 这三个子项目
#   全程吃不到 -Oz，用的是 NDK 工具链的默认 -O0/-O2。
#
#   实测 arm64 壳（strip 后）逐库累加：
#     壳自己 24 个 .o          171,464 B
#     + mbedtls                183,616 B   (+12 KB)
#     + minizip                207,312 B   (+24 KB)
#     + bytehook               242,408 B   (+35 KB)
#     + Dobby                  266,048 B   (+24 KB)
#   第三方合计约 95 KB，占壳本体的 36%。
#
# 所以把 -Oz / -fvisibility=hidden 提到最前面。
# ⚠️ Debug 不设（保留展开表，便于崩溃回溯定位）。
if(NOT "${CMAKE_BUILD_TYPE}" STREQUAL "Debug")
    set(OPTIMIZATION_LEVEL "-Oz")
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fvisibility=hidden ${OPTIMIZATION_LEVEL}")
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -fvisibility=hidden ${OPTIMIZATION_LEVEL}")
endif()

# ⚠️ 必须在 add_subdirectory(external/mbedtls) **之前**设置 ——
#    它是在 mbedtls 的 CMakeLists 里被读取的（MBEDTLS_CONFIG_FILE CACHE 变量）。
# ⚠️ 改密钥链（dpt_keyladder.c / dpt_build_config.c）时必须同步检查
#    本配置是否少开了模块 —— 少了会在链接期报 undefined reference（硬失败，
#    比运行期崩好），但若某个模块只在运行期某分支用到，则会静默崩。
set(MBEDTLS_CONFIG_FILE
    "${CMAKE_CURRENT_SOURCE_DIR}/dpt_mbedtls_config.h"
    CACHE FILEPATH "dpt minimal mbedtls config" FORCE)
message("mbedtls config: ${MBEDTLS_CONFIG_FILE} (minimal, 5 modules)")

# ══ 关展开表/unwind ══════════════════════════════════════════════════
# ⚠️⚠️ 必须放在【所有 add_subdirectory / add_library 之前】（2026-12-08 修）
#
# 原来这两行写在文件后段（原 line 162/163），而 mbedtls / bytehook /
# minizip-ng / Dobby 的 target 在 line 60-82 就创建完了。**CMake 在
# target 创建时就把 CMAKE_C_FLAGS 固化进该 target 的编译命令行**，
# 之后再改 CMAKE_C_FLAGS 对它们无效 —— 于是四个第三方静态库全都带着
# NDK 默认的 `-funwind-tables` 编出 .eh_frame，链接进壳 so 里。
#
# 实测后果（v1.6.1 的 arm64 libxixin.so）：
#   .eh_frame 17,128 B + .eh_frame_hdr 3,028 B = 20,156 B（占 so 7.3%）
#   .eh_frame_hdr 里 **377 条 FDE**，位置从 0xe690 一直到 0x37b3c ——
#   覆盖整个 .text，说明确实来自第三方库而不只是主工程。
#   377 条 FDE 等于把「壳有多少个函数、每个多大」原样公布给逆向者，
#   而壳本身不用 C++ 异常（全仓库 try/catch/throw = 0），这些表纯属白送。
#
# 为什么这些 flag 安全（v1.5.3 已论证，此处沿用）：
#   · mbedtls 的 sha256.c 用 setjmp/longjmp 探测 ARMv8 crypto ——
#     但那两个符号来自 **libc 外部引用**（实测 dynsym: U sigsetjmp@LIBC /
#     U siglongjmp@LIBC），不依赖本 so 的 .eh_frame。
#   · Dobby 无 C++ 异常，bytehook/minizip-ng 是纯 C。
#   · 壳内 try/catch/throw = 0（脚本统计过）。
#   ⚠️ 若将来给壳或第三方加 C++ 异常，必须移除这些 flag，否则 catch 不生效。
#
# 只对 Release 生效（Debug 保留展开表，便于崩溃回溯定位）。
# ⚠️⚠️ 变量引用必须加引号（2026-12-09 实测，这是体积膨胀的真正根因）：
#   写成 if(${CMAKE_BUILD_TYPE} STREQUAL "Debug") 时，若该变量为空，
#   CMake 把它展开成 if(STREQUAL "Debug") —— 参数个数不足，
#   配置报错或走错分支（把下面设 -Oz 的那段跳过去）。
#   症状极隐蔽：能编过，但 .text 大 4 倍，只有对比 .o 才看得出来。
#   实测同一份 dpt.cpp：有 -Oz 时 .text 10,804 B / 254 段；没有时 47,996 B / 866 段。
if(NOT "${CMAKE_BUILD_TYPE}" STREQUAL "Debug")
    set(CMAKE_C_FLAGS   "${CMAKE_C_FLAGS}   -fno-asynchronous-unwind-tables -fno-unwind-tables")
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -fno-asynchronous-unwind-tables -fno-unwind-tables")
endif()

add_subdirectory(external/mbedtls)
include_directories(external/mbedtls/include)

file(GLOB BHOOK_SOURCE external/bhook/bytehook/src/main/cpp/*.c)
add_library(bytehook STATIC ${BHOOK_SOURCE})
target_include_directories(bytehook PUBLIC
        external/bhook/bytehook/src/main/cpp
        external/bhook/bytehook/src/main/cpp/include
        external/bhook/bytehook/src/main/cpp/third_party/bsd
        external/bhook/bytehook/src/main/cpp/third_party/lss)
target_link_libraries(bytehook log)

# ⚠️⚠️ r29(NDK 29.0) 下 bh_util.c 编不过（2026-12-09 实测）：
#   bh_util.c:46: error: use of undeclared identifier 'PAGE_MASK'
#   bh_util.c:50: error: use of undeclared identifier 'PAGE_SIZE'
#   根因：bh_util.c 靠 <sys/user.h> 间接带出 PAGE_SIZE/PAGE_MASK，
#   而 r29 的 bionic header 不再传递这两个（它们本来是内核 asm/page.h 的）。
#
# 修法选择：不改 submodule（bytehook 是外部仓库，改了下次 sync 就丢），
#   在这里给 target 补定义。值取 ARM64 的 4 KiB 页：
#     PAGE_SIZE  4096
#     PAGE_MASK  ~(PAGE_SIZE-1) = 0xfffffffffffff000
#   ⚠️ 这是【编译期常量】，如果将来上 16 KiB 页设备，bytehook 的
#   page_start 计算会错。本项目当前只跑 4 KiB 页的 Android（且 dpt 壳
#   的 segment 读取不依赖它，只有 bytehook 的 hook 校验用），可接受。
target_compile_definitions(bytehook PRIVATE
        PAGE_SIZE=4096UL
        PAGE_MASK=0xfffffffffffff000UL)

add_subdirectory(external/minizip-ng)

if(NOT TARGET dobby)
    set(DOBBY_DIR external/Dobby)
    macro(SET_OPTION option value)
        set(${option} ${value} CACHE INTERNAL "" FORCE)
    endmacro()
    SET_OPTION(DOBBY_DEBUG OFF)
    SET_OPTION(DOBBY_GENERATE_SHARED OFF)
    add_definitions(-DLOGGING_DISABLE)
    add_subdirectory(${DOBBY_DIR} dobby)
    get_property(DOBBY_INCLUDE_DIRECTORIES
            TARGET dobby
            PROPERTY INCLUDE_DIRECTORIES)
    include_directories(
            .
            ${DOBBY_INCLUDE_DIRECTORIES}
            $<TARGET_PROPERTY:dobby,INCLUDE_DIRECTORIES>
    )
endif()


add_definitions(-DDECRYPT_BITCODE)

if("${CMAKE_BUILD_TYPE}" STREQUAL "Debug")
    add_definitions(-DDEBUG)
    message(WARNING "!!!WARNNING:opened log!!!")
else()
    # ⚠️ 优化级别已在文件前段设好（见上方的 -Oz 段），这里不再重复设。
    # ── --gc-sections（2026-10 补）──────────────────────────────────
    # NDK 的 CMake 工具链默认已带 -ffunction-sections/-fdata-sections
    # （$NDK/build/cmake/flags.cmake:30、android-legacy.toolchain.cmake:466），
    # 即编译期早就是"一函数一段"。**缺的一直是链接期回收**：
    # 不分段不回收 = 静态库整个 .o 被拉进 .text，用不到的函数也躺着。
    #
    # 实测（arm64 基线 754,480 B，其中 .text 469,048 B = 62.4%）：
    #   · 主工程 6 个 TU 自己的 .text 仅 ~152 KB
    #   · 其余 ~317 KB 来自静态库（mbedtls 82 模块全开 / Dobby / bytehook）
    # 孤立端到端实测（strip 后，只调 ChaCha20/AES/HMAC/SHA256 四个 API）：
    #   mbedtls 全量库 + 无 gc = 365,544 B
    #   mbedtls 全量库 + 本行   =  38,512 B   (-89.5%)
    # 即【仅本行这一个 flag】就能把静态库里未引用的函数全部回收，
    # 不需要先裁 mbedtls_config.h。裁 config 是进一步的优化，不是前提。
    #
    # ⚠️ 风险：被 hook 的函数、JNI 入口、段属性函数若被误回收会运行期崩溃。
    #    JNI_OnLoad/JNI_OnUnload 走 JNIEXPORT → 动态符号表引用，不会回收；
    #    DPT_UNKNOWN_DATA 走 KEEP_SYMBOL 同理。
    #    ⚠️ DPT_ENCRYPT 目前只有 section() 属性、没有 used/retain —— 这是既有的
    #    隐患（本次改动不引入也不修复），须由 CI + 真机验证兜底。
    set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -Wl,--exclude-libs,ALL -Wl,--gc-sections")
    message("closed log & stripped so symbols (gc-sections on)")

    # ── 关异常/RTTI/展开表（2026-11-10）────────────────────────────────
    # 收益（arm64 实测 474,672 → 预期约 290 KB）：
    #   itanium demangler        98,660 B   ← 死代码，见下
    #   .eh_frame + hdr          63,024 B
    #   libunwind                16,904 B
    #   .gcc_except_table         6,224 B
    #
    # ## 为什么可以关（每条都用符号表/反汇编验证过，不是推测）
    #
    # 1) demangler 98,660 B 是死代码：
    #    · 唯一入口 __cxa_demangle（仅 1528 B），全 so 反汇编搜 bl 调用 = 0 处
    #    · 它是被 libc++abi 的 cxa_default_handlers.cpp.o 拉进来的 ——
    #      那个函数只做"异常未捕获时打印可读类型名"，为一个提示文字占 98 KB 不值
    #    · 我们代码里 typeid / type_info::name() 用量 = 0
    #    · 关掉后未捕获异常的提示从 'std::bad_alloc' 变成 'St9bad_alloc'，仅此而已
    #
    # 2) .eh_frame（53 KB）与 libunwind（17 KB）可以关：
    #    · 我们代码里 backtrace() / execinfo.h / libunwind API 用量 = 0
    #    · 反汇编里 libunwind 符号被引用次数 = 0
    #    · 壳的 crash handler（dpt_install_crash_handler）**不做栈回溯** ——
    #      它只打印自己维护的状态变量（g_last_location / mprotect / methodIdx），
    #      然后把信号转发给系统，由 **debuggerd 生成 tombstone**。
    #      debuggerd 是系统进程，用它自己的 libunwind，与我们的 .eh_frame 无关。
    #    · .eh_frame 的唯一用途是"C++ 异常在壳内部抛出并被捕获时做栈展开"，
    #      而全仓库 try/catch/throw 用量 = 0（脚本排除注释后统计）
    #
    # 3) 第三方库均无异常依赖（逐个 grep 确认）：
    #    bhook（纯 C）、Dobby（source/ 无 try/throw）、minizip（纯 C）
    #
    # ## 风险（如实）
    #
    # · std::string 分配失败时 libc++ 内部会 throw bad_alloc —— 无异常模式下
    #   改为 abort()。但壳里没有 catch，抛出来本来就是 terminate，行为等价。
    # · 若将来给壳加 try/catch，必须同时去掉这两个 flag，否则 catch 不生效。
    # · 需要真机验证：patchClass 是类加载热路径，任何异常行为变化都会导致
    #   App 起不来（CI 只能验编译，验不了运行期）。
    #
    # ⚠️ 2026-12-08：unwind 两项**已上移到文件前段**（所有 add_subdirectory
    #    之前）—— 写在这里对 mbedtls/bytehook/minizip-ng/Dobby 无效，因为
    #    CMake 在 target 创建时就固化了 flags。详见前段那段注释与实测数据
    #    （377 条 FDE / 20,156 B）。这里保留 unwind 两项只为「主 target 的
    #    target_compile_options 之外再加一道」，真正生效的是前段那处。
    set(CMAKE_C_FLAGS   "${CMAKE_C_FLAGS}   -fno-exceptions -fno-rtti -fno-asynchronous-unwind-tables -fno-unwind-tables")
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -fno-exceptions -fno-rtti -fno-asynchronous-unwind-tables -fno-unwind-tables")
    message("exceptions/rtti OFF; unwind tables OFF at file top (before 3rd-party targets)")
endif()

message("so name: ${SO_NAME}")

if(NOT DEFINED DPT_BUILD_KEY OR DPT_BUILD_KEY STREQUAL "")
    message(FATAL_ERROR "DPT_BUILD_KEY is required")
endif()
message("dpt build key: ${DPT_BUILD_KEY}")

add_compile_definitions(JNI_BRIDGE_NAME="${JNI_BRIDGE_NAME}")
add_compile_definitions(SO_NAME="lib${SO_NAME}.so")
add_compile_definitions(DPT_BUILD_KEY="${DPT_BUILD_KEY}")

# ── 段加密派生链的编译期种子（2026-10-26）─────────────────────────
# master = SHA256(DPT_KL_SEED || CRC32(.text) || "dpt-kl-v1")
#   · 为什么不是 CMake string(RANDOM)：CMake 按 ABI configure，每个 ABI 会
#     各生成一把 seed → 4 个 so 4 把 seed，而 dpt.jar 只读一个
#     shell-files/keyladder-seed.txt，必然对不上。
#   · 所以唯一来源是 Gradle：root build.gradle 生成 keyladderSeed 并持久化，
#     shell/build.gradle 用 -DDPT_KL_SEED 传给 4 个 ABI，afterAssembleCopy
#     落盘到 executable/shell-files/ —— 打包侧与运行期 C 同源。
#   · 为什么必须是 16 位 hex：dpt_keyladder.c 按 0x%016llx 解析。
if(NOT DEFINED DPT_KL_SEED OR DPT_KL_SEED STREQUAL "")
    message(FATAL_ERROR "DPT_KL_SEED is required. shell/build.gradle must pass -DDPT_KL_SEED (root build.gradle generates one per build).")
endif()
# STRIP 必须有：外部传入的字符串可能带尾随空白，直接喂给 MATCHES 会误判非法。
string(STRIP "${DPT_KL_SEED}" DPT_KL_SEED)
string(LENGTH "${DPT_KL_SEED}" _kl_seed_len)

# ⚠️ CMake 的 MATCHES 不支持 {n} 量词 —— "^[0-9a-fA-F]{16}$" 会恒假
#    （本地 3.31 / CI 3.22 都是；实测 seed 合法也报 FAILED）。
#    所以长度用 string(LENGTH) 单独比，字符集用 + 通配。
if(NOT _kl_seed_len EQUAL 16 OR NOT DPT_KL_SEED MATCHES "^[0-9a-fA-F]+$")
    message(FATAL_ERROR "DPT_KL_SEED 必须是 16 位十六进制字符串，当前长度 ${_kl_seed_len}: [${DPT_KL_SEED}]")
endif()
add_compile_definitions(DPT_KL_SEED=0x${DPT_KL_SEED}ULL)
message("keyladder seed: 0x${DPT_KL_SEED} (per-build, from Gradle)")

include_directories(./ )
include_directories(./common)

add_library(${SO_NAME} SHARED ${DPT_NATIVE_SOURCE})

# ══ 静态库形态（2026-12-08）════════════════════════════════════════
# 为什么同时产出 .a：
#   消费方（artifact-pipeline）需要把 dex2c 的转译产物编进【壳 so】，
#   这样「系统必调的生命周期方法」的实现在壳里 → 壳成为运行的必要条件。
#   而壳若只发预编译 .so，就永远定型、无法内联 per-App 的 cpp。
#   → 改成发 .a（源码不公开，同 nox 的分发形态），消费方现场链接。
#
# ⚠️ 静态库的三条硬约束（缺一就废，见 nox AGENTS §5.2 同类教训）：
#   ① 消费方链接时必须 -Wl,--whole-archive：本库里 JNI_OnLoad /
#      ncg_strkey 没有「显式引用者」，按需拉取会整个丢弃 → 壳直接消失。
#   ② .a 与 NDK/编译器版本绑定：用 clang-XX 编的 .o 不能和 clang-YY 混链。
#   ③ 导出符号必须保留：JNI_OnLoad(JNI 入口) / JNI_OnUnload /
#      ncg_strkey(nc 取字符串种子)。它们靠 visibility("default") 保留，
#      与 -fvisibility=hidden 不冲突。
add_library(${SO_NAME}_static STATIC ${DPT_NATIVE_SOURCE})
set_target_properties(${SO_NAME}_static PROPERTIES OUTPUT_NAME ${SO_NAME})

# 静态库要跟 SHARED 完全同一套编译选项，否则同一份源码两种行为。
target_compile_options(${SO_NAME}_static PRIVATE
        -Wall
        -Wextra
        -Werror
        $<$<COMPILE_LANGUAGE:CXX>:-fno-exceptions -fno-rtti>
        -fno-asynchronous-unwind-tables
        -fno-unwind-tables
)
target_include_directories(${SO_NAME}_static PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CMAKE_CURRENT_SOURCE_DIR}/common
        ${CMAKE_CURRENT_SOURCE_DIR}/external/Dobby/include
)

# ⚠️⚠️ 必须 link 这些库（即使静态库不解析符号）—— 只为拿到它们的
#    【传递性 include 路径】。CI 实测：不 link 时 dpt_util.cpp 报
#    'mz_strm.h' file not found、dpt_hook.cpp 报 'mz_zip.h' file not found，
#    因为 minizip 的 include 目录是它 CMake target 的 INTERFACE 属性，
#    只有 link 才传播过来。
#
# 静态库本身不解析符号，所以这里不会把 .a/.so 内容拉进来 ——
# 最终由消费方链接时自己提供 -lz -llog -landroid -ldl -lm。
target_link_libraries(${SO_NAME}_static PUBLIC
            MINIZIP::minizip
            dobby
            bytehook
            MbedTLS::mbedcrypto
)

# ⚠️⚠️ 必须让 SHARED 显式依赖 STATIC（2026-12-08 实测教训）：
#   AGP 用 ninja 构建时，默认只构建【最终产物】所在的 target 图。
#   单纯声明 add_library(... STATIC ...) 并不会让它被构建 ——
#   实测 CI 日志里连一条 "Linking C static library libxixin.a" 都没有，
#   shell-files/libs/<abi>/libxixin.a 从头到尾不存在。
#   加 add_dependencies 后 .a 进入构建图，才会真正产出。
#
# ⚠️ 注意这只影响【构建顺序】，不影响链接：SHARED 并不链接 STATIC
#   （我们不需要它链进来 —— 两份内容重复，体积白涨）。
add_dependencies(${SO_NAME} ${SO_NAME}_static)
# 静态库不链接依赖（静态库不解析符号），但需要同样的 include 路径，
# 由消费方自己提供 -lz -llog -landroid -ldl -lm。


find_library(log-lib log)
find_library(android-lib android)

target_compile_options(${SO_NAME} PRIVATE
        -Wall
        -Wextra
        -Werror
        # ── 关异常/RTTI/展开表（2026-11-10）──────────────────────────
        # 为什么必须在这里再写一遍（而不是只靠上面的 CMAKE_C/CXX_FLAGS）：
        #   NDK 工具链默认往 C/CXX_FLAGS 里加 `-funwind-tables`
        #   （CI 日志实测：-fdata-sections -ffunction-sections -funwind-tables）。
        #   它与 -fno-unwind-tables 冲突，谁在命令行后面谁生效。
        #   target_compile_options 的参数排在 NDK 默认值之后，能确保压住它。
        #
        # 这几项只为体积：见上面 set(CMAKE_CXX_FLAGS ...) 处的完整论证
        # （demangler 死代码 98,660 B + .eh_frame 53 KB + libunwind 17 KB）。
        $<$<COMPILE_LANGUAGE:CXX>:-fno-exceptions -fno-rtti>
        -fno-asynchronous-unwind-tables
        -fno-unwind-tables
)
target_link_options(${SO_NAME} PRIVATE
        "-Wl,-z,max-page-size=16384"
)

target_link_libraries(${SO_NAME}
            ${log-lib}
            z
            MINIZIP::minizip
            dobby
            bytehook
            ${android-lib}
            MbedTLS::mbedcrypto
        )

ENABLE_LANGUAGE(ASM)