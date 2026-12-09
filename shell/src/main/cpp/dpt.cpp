//
// Created by luoyesiqiu
//

#include "dpt.h"
#include "dpt_keyladder.h"
#include "dpt_cert.h"
#include "dpt_crypto.h"
#include "common/dpt_json.h"   // 极简字段提取，取代 external/json/json.hpp（体积优化）

#include <mz_strm.h>

#include <memory>
#include <mutex>

using namespace dpt;

static pthread_mutex_t g_write_dexes_mutex = PTHREAD_MUTEX_INITIALIZER;

// Defined further down with the Task 1.8 package cache and the Task 1.4
// in-memory path; declared here because combineDexElements sits above their
// definitions.
static void ensure_package_loaded(JNIEnv *env, void **package_addr, size_t *package_size);
static void release_package(void *package_addr, size_t package_size);
DPT_ENCRYPT static bool combineInMemoryDexElements(JNIEnv *env, jobject targetClassLoader);

static jobject g_realApplicationInstance = nullptr;
static jclass g_realApplicationClass = nullptr;

std::optional<std::tuple<uint8_t *,size_t>> g_codeItemFileData;

DPT_DATA_SECTION uint8_t DATA_SECTION_BITCODE[] = ".bitcode";
DPT_DATA_SECTION uint8_t DATA_SECTION_RO_DATA[] = ".rodata";

/* 注：DPT_UNKNOWN_DATA 已删除，不要再加回来。
 * 它是导出符号（readelf 可定位、dd 可读），曾用于携带密钥材料；
 * 现在全部密钥由派生链现算，产物里不应存在任何密钥载体。
 * 留一个"空哨兵"同样有害 —— 那是个叫得上名字的逆向锚点。 */

ShellConfig g_shell_config;

// When true, the protected dexes are loaded from the zip embedded in
// classes.dex through InMemoryDexClassLoader elements instead of being written
// to code_cache. Off by default (opt in with --use-inmemory-dex or the
// use_inmemory_dex config key); decided once in read_shell_config (API >= 29
// and the flag on). combineDexElements may only turn it off, when it falls
// back to the on-disk path.
bool g_use_in_memory_dex = false;

/* 前向声明：gseed 的实现放在文件后部（配置读取之后），此处先声明。 */
DPT_ENCRYPT jlong get_stub_seed_export(JNIEnv *env, jclass);

static JNINativeMethod gMethods[] = {
        {"craoc", "(Ljava/lang/String;)V",                               (void *) callRealApplicationOnCreate},
        {"ia",    "()V", (void *) init_app},
        {"gap",   "()Ljava/lang/String;",         (void *) getSourceDirExport},
        {"gdp",   "()Ljava/lang/String;",         (void *) getCompressedDexesPathExport},
        {"rcf",   "()Ljava/lang/String;",         (void *) readAppComponentFactory},
        {"rapn",   "()Ljava/lang/String;",        (void *) readApplicationName},
        {"cbde",   "(Ljava/lang/ClassLoader;)V",  (void *) combineDexElements},
        {"rde",   "(Ljava/lang/ClassLoader;Ljava/lang/String;)V",        (void *) removeDexElements},
        {"ra", "(Ljava/lang/String;)Ljava/lang/Object;",                               (void *) replaceApplication},
        {"clinit", "()V",                               (void *) clinit},
        /* gseed：返回字符串解密桩的密钥流种子（packer 联动用）。
         *
         * 谁用：stringenc 注入的桩类，其 <clinit> 里 `SEED = ...->gseed()`。
         * 为什么由壳提供：桩在联动时已合并进壳 dex、4 个算法方法 native 化进
         *   libnc.so；此时 SEED 若仍是 dex 字面量，脱壳者读壳 dex 就拿到密钥，
         *   前两步白做。从这里取 = 删壳即拿不到，App 崩 —— 联动才成立。
         * 返回 0 = 未启用联动（或配置里没写 stub_seed）。 */
        {"gseed", "()J",                                 (void *) get_stub_seed_export}
};

DPT_ENCRYPT jobjectArray makePathElements(JNIEnv* env,const char *pathChs) {
    jstring path = env->NewStringUTF(pathChs);
    java_io_File file(env,path);

    java_util_ArrayList files(env);
    files.add(file.getInstance());
    java_util_ArrayList suppressedExceptions(env);

    clock_t cl = clock();
    jobjectArray elements;
    if(android_get_device_api_level() >= __ANDROID_API_M__) {
        elements = dalvik_system_DexPathList::makePathElements(env,
                                                    files.getInstance(),
                                                    nullptr,
                                                    suppressedExceptions.getInstance());
    }
    else {
        elements = dalvik_system_DexPathList::makeDexElements(env,
                                                    files.getInstance(),
                                                    nullptr,
                                                    suppressedExceptions.getInstance());
    }
    printTime("makePathElements success, took = ", cl);
    return elements;
}

DPT_ENCRYPT void combineDexElement(JNIEnv* env, jclass __unused, jobject targetClassLoader, const char* pathChs) {
    jobjectArray extraDexElements = makePathElements(env,pathChs);

    dalvik_system_BaseDexClassLoader targetBaseDexClassLoader(env,targetClassLoader);

    jobject originDexPathListObj = targetBaseDexClassLoader.getPathList();

    dalvik_system_DexPathList targetDexPathList(env,originDexPathListObj);

    jobjectArray originDexElements = targetDexPathList.getDexElements();

    jsize extraSize = env->GetArrayLength(extraDexElements);
    jsize originSize = env->GetArrayLength(originDexElements);

    dalvik_system_DexPathList::Element element(env, nullptr);
    jclass ElementClass = element.getClass();
    jobjectArray  newDexElements = env->NewObjectArray(originSize + extraSize,ElementClass, nullptr);

    for(int i = 0;i < originSize;i++) {
        jobject elementObj = env->GetObjectArrayElement(originDexElements, i);
        env->SetObjectArrayElement(newDexElements,i,elementObj);
    }

    for(int i = originSize;i < originSize + extraSize;i++) {
        jobject elementObj = env->GetObjectArrayElement(extraDexElements, i - originSize);
        env->SetObjectArrayElement(newDexElements,i,elementObj);
    }

    targetDexPathList.setDexElements(newDexElements);

    DLOGD("success");
}

DPT_ENCRYPT void combineDexElements(JNIEnv* env, jclass klass, jobject targetClassLoader) {
    if(g_use_in_memory_dex && !combineInMemoryDexElements(env, targetClassLoader)) {
        // Task 1.4 fallback: in-memory loading failed, so the zip was never
        // (or could not be) prepared. Write it now, then take the regular
        // on-disk path below.
        ELOG("in-memory dex combine failed, falling back to %s", DEXES_ZIP_NAME);
        g_use_in_memory_dex = false;
        pthread_mutex_lock(&g_write_dexes_mutex);
        void *package_addr = nullptr;
        size_t package_size = 0;
        ensure_package_loaded(env, &package_addr, &package_size);
        extractDexesInNeeded(env, package_addr, package_size);
        release_package(package_addr, package_size);
        pthread_mutex_unlock(&g_write_dexes_mutex);
    }

    if(!g_use_in_memory_dex) {
        char compressedDexesPathChs[256] = {0};
        getCompressedDexesPath(env,compressedDexesPathChs, ARRAY_LENGTH(compressedDexesPathChs));
        combineDexElement(env, klass, targetClassLoader, compressedDexesPathChs);
    }

#ifndef DEBUG
    junkCodeDexProtect(env);
#endif
    DLOGD("success");
}

DPT_ENCRYPT void removeDexElements(JNIEnv* env,jclass __unused,jobject classLoader,jstring elementName){
    dalvik_system_BaseDexClassLoader oldBaseDexClassLoader(env,classLoader);

    jobject dexPathListObj = oldBaseDexClassLoader.getPathList();

    dalvik_system_DexPathList dexPathList(env,dexPathListObj);

    jobjectArray dexElements = dexPathList.getDexElements();

    jint oldLen = env->GetArrayLength(dexElements);

    jint newLen = oldLen;
    const char *removeElementNameChs = env->GetStringUTFChars(elementName,nullptr);

    for(int i = 0;i < oldLen;i++) {
        jobject elementObj = env->GetObjectArrayElement(dexElements, i);

        dalvik_system_DexPathList::Element element(env,elementObj);
        jobject fileObj = element.getPath();
        java_io_File javaIoFile(env,fileObj);
        jstring fileName = javaIoFile.getName();
        if(fileName == nullptr){
            DLOGW("got an empty file name");
            continue;
        }
        const char* fileNameChs = env->GetStringUTFChars(fileName,nullptr);
        DLOGD("removeDexElements[%d] old path = %s",i,fileNameChs);

        if(strncmp(fileNameChs,removeElementNameChs,256) == 0){
            newLen--;
        }
        env->ReleaseStringUTFChars(fileName,fileNameChs);
    }

    dalvik_system_DexPathList::Element arrayElement(env, nullptr);
    jclass ElementClass = arrayElement.getClass();
    jobjectArray newElementArray = env->NewObjectArray(newLen,ElementClass,nullptr);

    DLOGD("oldlen = %d , newlen = %d",oldLen,newLen);

    jint newArrayIndex = 0;

    for(int i = 0;i < oldLen;i++) {
        jobject elementObj = env->GetObjectArrayElement(dexElements, i);

        dalvik_system_DexPathList::Element element(env,elementObj);
        jobject fileObj = element.getPath();
        java_io_File javaIoFile(env,fileObj);
        jstring fileName = javaIoFile.getName();
        if(fileName == nullptr){
            DLOGW("got an empty file name");
            continue;
        }
        const char* fileNameChs = env->GetStringUTFChars(fileName,nullptr);

        if(strncmp(fileNameChs,removeElementNameChs,256) == 0){
            DLOGD("will remove item: %s",fileNameChs);
            env->ReleaseStringUTFChars(fileName,fileNameChs);
            continue;
        }
        env->ReleaseStringUTFChars(fileName,fileNameChs);

        env->SetObjectArrayElement(newElementArray,newArrayIndex++,elementObj);
    }

    dexPathList.setDexElements(newElementArray);
    DLOGD("success");
}

DPT_ENCRYPT jstring readAppComponentFactory(JNIEnv *env, jclass __unused) {
    DLOGD("result: '%s'", g_shell_config.application_component_factory.c_str());
    return env->NewStringUTF(g_shell_config.application_component_factory.c_str());
}

DPT_ENCRYPT jstring readApplicationName(JNIEnv *env, jclass __unused) {

    DLOGD("result: '%s'", g_shell_config.application_name.c_str());
    return env->NewStringUTF(g_shell_config.application_name.c_str());
}

DPT_ENCRYPT void antiRisk() {
    bool needDetect = ((g_shell_config.risk_check_flags & FLAG_DISABLE_FRIDA_DETECT) == 0)
            || ((g_shell_config.risk_check_flags & FLAG_DISABLE_CRC_DETECT) == 0)
            || ((g_shell_config.risk_check_flags & FLAG_DISABLE_ANTI_DEBUG) == 0);
    if (needDetect) {
        detectRisk();
    }
}

void decrypt_section(const char* section_name, int temp_prot, int target_prot) {
    Dl_info info;
    dladdr((const void *)decrypt_section,&info);
    std::string so_path = {};

    if (info.dli_fname != nullptr) {
        if (info.dli_fname[0] == '/') {
            so_path.assign(info.dli_fname);
        } else {
            auto path = find_so_path(info.dli_fname);
            so_path.assign(path);
        }
    }

    if(so_path.empty()) {
        auto path = find_so_path(SO_NAME);
        so_path.assign(path);
    }

    Elf_Shdr shdr = {};

    get_elf_section(&shdr, so_path.c_str(), section_name);
    Elf_Off offset = shdr.sh_offset;
    Elf_Word size = shdr.sh_size;

    DLOGD("section name: %s, offset: %p, size: %d", section_name, (uint8_t *)offset, size);
    void *target = (u_char *)info.dli_fbase + offset;

    /* ── RC4 密钥：由证书派生链现算，产物里不存在任何密钥材料 ────────
     *
     *   k = HKDF(SHA256(seed || CRC32(.text) || "dpt-kl-v1"),
     *            SHA256(APK证书DER), "dpt-sec-v1"+pkg, 16)
     *
     * 证书从【已安装 APK】读（dpt_cert.c，纯 C —— 本函数在 init_array
     * 里跑，早于 JNI_OnLoad，没有 JNIEnv）。包名从 /proc/self/cmdline
     * 取并截到首个 ':' 前（子进程带 :remote 后缀，不截会让它们 fail-closed）。
     *
     * ⚠️ 失败即 fail-closed：取不到就不解密，段保持密文 → 后续调用踩到
     *    密文 SIGILL。这比"用错 key 解出乱码"好 —— 乱码的崩溃难以归因。
     *
     * ⚠️ 时序：此时 read_shell_config()（JNI_OnLoad）还没跑，
     *    g_shell_config.aes_key 不可用，必须自己走派生链。 */
    uint8_t sec_key[DPT_KL_KEY_LEN];
    if (dpt_kl_derive_section_key(so_path.c_str(), sec_key) != 0) {
        ELOG("derive section key failed (%s) — fail-closed, section stays cipher", section_name);
        abort();
    }

    int ret = dpt_mprotect(target, (void *)((uint8_t *)target + size), temp_prot);
    if(ret == -1) {
        memset(sec_key, 0, sizeof(sec_key));
        abort();
    }

    u_char *bitcode = (u_char *)malloc(size);
    struct rc4_state dec_state;
    rc4_init(&dec_state, sec_key, sizeof(sec_key));
    rc4_crypt(&dec_state, reinterpret_cast<const u_char *>(target),
              reinterpret_cast<u_char *>(bitcode),
              size);

    memcpy(target,bitcode,size);
    DPT_FREE(bitcode);
    /* 用完即擦：key 在内存里多留一刻都是多给攻击者一个 dump 窗口 */
    memset(sec_key, 0, sizeof(sec_key));

    int mprotect_ret = dpt_mprotect(target,(void *)((uint8_t *)target + size),target_prot);
    if(mprotect_ret == -1) {
        abort();
    }
}

void decrypt_bitcode() {
    decrypt_section((char *)DATA_SECTION_BITCODE, PROT_READ | PROT_WRITE | PROT_EXEC, PROT_READ | PROT_EXEC);
}

void init_dpt() {
#ifdef DECRYPT_BITCODE
    decrypt_bitcode();
#endif
    DLOGI("call!");

    // Crash diagnostics: install before dpt_hook() -> before bytehook_init(),
    // so bhook keeps its own SIGSEGV/SIGBUS handler and forwards to ours only
    // for faults it does not consume. See dpt_hook.cpp.
    dpt_install_crash_handler();

    dpt_hook();
}

jclass getRealApplicationClass(JNIEnv *env, const char *applicationClassName) {
    if (g_realApplicationClass == nullptr) {
        jclass applicationClass = env->FindClass(applicationClassName);
        g_realApplicationClass = (jclass) env->NewGlobalRef(applicationClass);
    }
    return g_realApplicationClass;
}

DPT_ENCRYPT jobject getApplicationInstance(JNIEnv *env, jstring applicationClassName) {
    if (g_realApplicationInstance == nullptr) {
        const char *applicationClassNameChs = env->GetStringUTFChars(applicationClassName, nullptr);

        size_t len = strnlen(applicationClassNameChs,128) + 1;
        char *appNameChs = static_cast<char *>(calloc(len, 1));
        parseClassName(applicationClassNameChs, appNameChs);

        DLOGD("getApplicationInstance %s -> %s",applicationClassNameChs,appNameChs);


        jclass appClass = getRealApplicationClass(env, appNameChs);
        jmethodID _init = env->GetMethodID(appClass, "<init>", "()V");
        jobject appInstance = env->NewObject(appClass, _init);
        if (env->ExceptionCheck() || nullptr == appInstance) {
            env->ExceptionClear();
            DLOGW("getApplicationInstance fail!");
            return nullptr;
        }
        g_realApplicationInstance = env->NewGlobalRef(appInstance);

        free(appNameChs);
        DLOGD("getApplicationInstance success!");

    }
    return g_realApplicationInstance;
}

int getRandom(int l, int r) {
    static std::mt19937 gen(std::random_device{}());
    std::uniform_int_distribution<> dist(l, r);
    return dist(gen);
}

DPT_ENCRYPT jlong get_stub_seed_export(JNIEnv *env, jclass) {
    (void) env;
    return (jlong) g_shell_config.stub_seed;
}

/* 字符串密钥种子导出（2026-11-10）。给纯 C 桩用：
 * 纯 C 桩（--stringenc-native）的密钥此前是编译期常量，脱壳后丢掉壳 so
 * 仍能解密。本函数让种子改为运行期从壳取，与 Java 桩的 gseed() 同源
 * （都是 g_shell_config.stub_seed），但走 C 符号而非 JNI —— 纯 C 侧
 * 没有 JNIEnv。派生（种子→密钥）交给 libnc.so，壳只管「种子是什么」。
 *
 * 三个属性缺一不可（都实测过）：
 *   extern "C"            → 否则 mangling 成 _Z10ncg_strkeyv，dlsym 找不到
 *                           （v1.6.0 实测：功能正常但联动静默失效）
 *   used, retain          → 本 so 开了 --gc-sections，而引用方是运行期
 *                           dlsym，链接期看不到引用 → 会被回收
 *   visibility("default") → 编译带 -fvisibility=hidden，不加就藏起来
 *
 * 保密边界（与 gseed 相同，未引入新弱点）：种子明文返回，但其保密性靠
 * ① .bitcode 加密段 ② assets/xixin_config 的 AES —— 拿到 so 且能解这两层
 * 才能得到种子。符号名固定（不随机化）：它必须在 libnc.so 侧以字面量
 * 出现，随机化要跨仓库传名，先把链路打通。
 *
 * 📖 完整契约见 artifact-pipeline/docs/模块联动关系.md 联动⑧ + §1.0。
 */
extern "C" __attribute__((used, retain, visibility("default")))
uint64_t ncg_strkey(void) {
    return g_shell_config.stub_seed;
}

DPT_ENCRYPT void clinit(JNIEnv *env, jclass) {
    int rand = getRandom(1, 100);
    if(rand % 2 == 0) {
        veritySignature(env);
    }
}

DPT_ENCRYPT void callRealApplicationOnCreate(JNIEnv *env, jclass, jstring realApplicationClassName) {

    jobject appInstance = getApplicationInstance(env,realApplicationClassName);
    android_app_Application application(env,appInstance);
    application.onCreate();

    DLOGD("Application.onCreate() called!");

}

DPT_ENCRYPT jobject replaceApplication(JNIEnv *env, jclass klass, jstring realApplicationClassName){

    // replaceApplicationOnLoadedApk now creates the real Application via makeApplication()
    // and calls attach() on it internally. Use that single instance everywhere to avoid
    // the two-instance problem that caused SDK initialization state mismatches on API < 28.
    jobject appInstance = replaceApplicationOnLoadedApk(env, klass, realApplicationClassName);
    if (appInstance == nullptr) {
        DLOGW("replaceApplicationOnLoadedApk returned null!");
        return nullptr;
    }

    // Cache the correct instance so callRealApplicationOnCreate can find it later.
    if (g_realApplicationInstance != nullptr) {
        env->DeleteGlobalRef(g_realApplicationInstance);
    }
    g_realApplicationInstance = env->NewGlobalRef(appInstance);

    replaceApplicationOnActivityThread(env, klass, appInstance);
    DLOGD("replace application success");
    return appInstance;
}

DPT_ENCRYPT void replaceApplicationOnActivityThread(JNIEnv *env,jclass __unused, jobject realApplication){
    android_app_ActivityThread activityThread(env);
    activityThread.setInitialApplication(realApplication);
    DLOGD("setInitialApplication() called!");
}

DPT_ENCRYPT jobject replaceApplicationOnLoadedApk(JNIEnv *env, jclass __unused, jstring realApplicationClassName) {
    android_app_ActivityThread activityThread(env);

    jobject mBoundApplicationObj = activityThread.getBoundApplication();

    android_app_ActivityThread::AppBindData appBindData(env,mBoundApplicationObj);
    jobject loadedApkObj = appBindData.getInfo();

    android_app_LoadedApk loadedApk(env,loadedApkObj);

    //make it null
    loadedApk.setApplication(nullptr);

    jobject mAllApplicationsObj = activityThread.getAllApplication();

    java_util_ArrayList arrayList(env,mAllApplicationsObj);

    jobject removed = (jobject)arrayList.remove(0);
    if(removed != nullptr){
        DLOGD("proxy application removed");
    }

    jobject ApplicationInfoObj = loadedApk.getApplicationInfo();

    android_content_pm_ApplicationInfo applicationInfo(env,ApplicationInfoObj);

    // Get class name from the jstring parameter directly
    const char *applicationNameChs = env->GetStringUTFChars(realApplicationClassName, nullptr);
    DLOGD("applicationName = %s", applicationNameChs);
    char realApplicationNameChs[128] = {0};
    parseClassName(applicationNameChs, realApplicationNameChs);
    env->ReleaseStringUTFChars(realApplicationClassName, applicationNameChs);

    jstring realApplicationName = env->NewStringUTF(realApplicationNameChs);
    auto realApplicationNameGlobal = (jstring)env->NewGlobalRef(realApplicationName);

    android_content_pm_ApplicationInfo appInfo(env,appBindData.getAppInfo());

    //replace class name
    applicationInfo.setClassName(realApplicationNameGlobal);
    appInfo.setClassName(realApplicationNameGlobal);

    // makeApplication creates the real Application instance and calls attach() on it.
    // Capture and return the newly created instance so callers can use the same object.
    jobject newApp = loadedApk.makeApplication(JNI_FALSE, nullptr);

    DLOGD("makeApplication() called, newApp = %p", newApp);
    return newApp;
}


DPT_ENCRYPT static bool registerNativeMethods(JNIEnv *env) {
    const char *cls = g_shell_config.jni_class_name.c_str();

    /* ⚠️ 查找失败必须立刻返回，不能把 nullptr 传给 RegisterNatives ——
     * 那会让 ART 抛 "JNI DETECTED ERROR: java_class == null" 并 abort，
     * 栈顶只有 JNI_OnLoad，看不出真正的失败原因。
     * 带诊断信息的正常失败（返回 JNI_FALSE）比 ART 的断言好查得多。 */
    if (g_shell_config.jni_class_name.empty()) {
        ELOG("registerNativeMethods: jni_class_name is EMPTY (shell config not read?)");
        if (env->ExceptionCheck()) env->ExceptionClear();
        return JNI_FALSE;
    }

    jclass JniBridgeClass = env->FindClass(cls);
    if (JniBridgeClass == nullptr) {
        ELOG("registerNativeMethods: FindClass(%s) returned null", cls);
        if (env->ExceptionCheck()) env->ExceptionClear();
        return JNI_FALSE;
    }

    if (env->RegisterNatives(JniBridgeClass, gMethods,
                             sizeof(gMethods) / sizeof(gMethods[0])) == 0) {
        return JNI_TRUE;
    }
    ELOG("registerNativeMethods: RegisterNatives(%s) failed", cls);
    if (env->ExceptionCheck()) env->ExceptionClear();
    return JNI_FALSE;
}


// Map the APK once per process instead of once per caller (Task 1.8).
//
// read_shell_config (JNI_OnLoad) and init_app (JniBridge.ia) used to each do
// load_package + unload_package, mmap'ing the whole APK twice per startup.
// Everything either of them keeps is copied out of the mapping first, so
// holding the mapping alive is safe:
//   - g_codeItemFileData / writeDexAchieve get heap copies from
//     read_zip_file_entry (new uint8_t[])
//   - g_shell_config stores std::string copies of the decrypted JSON
//
// The mutex is heap-allocated so it outlives cleanup_package at process exit;
// the risk-detection thread may still be alive then.
#ifndef DPT_DISABLE_MMAP_CACHE
static std::mutex *g_package_mutex = new std::mutex();
static void *g_cached_package_addr = nullptr;
static size_t g_cached_package_size = 0;

static void ensure_package_loaded(JNIEnv *env, void **package_addr, size_t *package_size) {
    std::lock_guard<std::mutex> lg(*g_package_mutex);
    if (g_cached_package_addr != nullptr) {
        *package_addr = g_cached_package_addr;
        *package_size = g_cached_package_size;
        return;
    }
    // Loading inside the lock keeps two concurrent callers from mmap'ing twice
    // and one of the mappings leaking. A failed load is not cached, so the next
    // caller retries instead of getting a null mapping forever.
    load_package(env, package_addr, package_size);
    if (*package_addr != nullptr && *package_size > 0) {
        g_cached_package_addr = *package_addr;
        g_cached_package_size = *package_size;
    }
}

static void release_package(void *package_addr, size_t package_size) {
    // Intentionally does not unmap: the mapping is shared with the other
    // caller and stays valid until process exit (cleanup_package below).
    (void) package_addr;
    (void) package_size;
}

__attribute__((destructor)) static void cleanup_package() {
    std::lock_guard<std::mutex> lg(*g_package_mutex);
    if (g_cached_package_addr != nullptr) {
        unload_package(g_cached_package_addr, g_cached_package_size);
        g_cached_package_addr = nullptr;
        g_cached_package_size = 0;
    }
}
#else
// -DDPT_DISABLE_MMAP_CACHE restores the pre-Task-1.8 behaviour: map on every
// use, unmap immediately after.
static void ensure_package_loaded(JNIEnv *env, void **package_addr, size_t *package_size) {
    load_package(env, package_addr, package_size);
}

static void release_package(void *package_addr, size_t package_size) {
    unload_package(package_addr, package_size);
}
#endif

// ---- Task 1.4: InMemoryDexClassLoader ---------------------------------
//
// Instead of writing the zip out of classes.dex and combining the file, the
// protected dexes are handed to ART as direct ByteBuffers wrapped in a
// temporary InMemoryDexClassLoader; its dex elements are then appended to the
// app's DexPathList (a splice), exactly the way combineDexElement appends the
// extracted zip. The zip is never written to code_cache unless the fallback
// in combineDexElements triggers.

// Every dex buffer this shell handed to ART, with a snapshot of the dex
// header taken at registration. The location gate in dpt_hook.cpp consults
// this: ART gives every in-memory dex a location starting with
// "Anonymous-DexFile", including dexes loaded by the app itself, and only
// buffers registered here may be patched.
struct RegisteredInMemDex {
    const uint8_t *begin;
    size_t size;
    uint8_t header[sizeof(dex::Header)];
};
static std::mutex g_inmem_dex_mutex;
static std::vector<RegisteredInMemDex> g_inmem_dexes;

bool isShellInMemoryDex(const uint8_t *begin) {
    std::lock_guard<std::mutex> lg(g_inmem_dex_mutex);
    for (const auto &rec : g_inmem_dexes) {
        if (begin >= rec.begin && begin < rec.begin + rec.size) {
            return true;
        }
    }
    // Android 16 (v1.0.5): the in-memory DexFile ART passes to DefineClass
    // has a begin_ outside the registered buffer range, so the address check
    // alone rejected every protected class, the random filler was never
    // replaced, and ART's verifier rejected the Application with VerifyError.
    // Whatever ART did with the buffer, its dex still starts with the exact
    // header bytes we registered (dex header carries the file checksum and
    // SHA-1 signature, so a foreign in-memory dex cannot collide), so fall
    // back to matching on content.
    for (const auto &rec : g_inmem_dexes) {
        if (memcmp(begin, rec.header, sizeof(rec.header)) == 0) {
            return true;
        }
    }
    return false;
}

static void registerShellInMemoryDex(const uint8_t *begin, size_t size) {
    std::lock_guard<std::mutex> lg(g_inmem_dex_mutex);
    RegisteredInMemDex rec{};
    rec.begin = begin;
    rec.size = size;
    if (begin != nullptr && size >= sizeof(rec.header)) {
        memcpy(rec.header, begin, sizeof(rec.header));
    }
    g_inmem_dexes.push_back(rec);
}

// "classes.dex" -> 0, "classesN.dex" -> N-1, anything else -> -1.
// Mirrors DexUtils.getDexNumber on the packing side: the payload indexes each
// dex with exactly this number, and ART derives the runtime multidex suffix
// from the buffer's position inside the ByteBuffer[], so buffer position must
// equal payload dex index.
static int in_memory_dex_number(const char *name) {
    if (name == nullptr) {
        return -1;
    }
    static const std::string prefix = "classes";
    static const std::string suffix = ".dex";
    std::string s(name);
    if (s.size() < prefix.size() + suffix.size()
            || s.compare(0, prefix.size(), prefix) != 0
            || s.compare(s.size() - suffix.size(), suffix.size(), suffix) != 0) {
        return -1;
    }
    std::string digits = s.substr(prefix.size(), s.size() - prefix.size() - suffix.size());
    for (char c : digits) {
        if (c < '0' || c > '9') {
            return -1;
        }
    }
    if (digits.empty()) {
        return 0;
    }
    if (digits.size() > 4) {
        return -1;
    }
    return atoi(digits.c_str()) - 1;
}

// Read the embedded zip out of classes.dex, turn each classesN.dex entry into
// a direct ByteBuffer, and splice the resulting elements into
// targetClassLoader. Returns false on any problem; the caller then falls back
// to writing the zip and combining it the old way.
DPT_ENCRYPT static bool combineInMemoryDexElements(JNIEnv *env, jobject targetClassLoader) {
    void *package_addr = nullptr;
    size_t package_size = 0;
    ensure_package_loaded(env, &package_addr, &package_size);
    if (package_addr == nullptr || package_size == 0) {
        ELOG("in-memory dex: apk mapping unavailable");
        release_package(package_addr, package_size);
        return false;
    }

    auto entry = read_zip_file_entry(package_addr, package_size,
                                     AY_OBFUSCATE(COMBINE_DEX_FILES_NAME_IN_ZIP));
    release_package(package_addr, package_size);
    if (!entry.has_value()) {
        ELOG("in-memory dex: no %s in apk", COMBINE_DEX_FILES_NAME_IN_ZIP);
        return false;
    }

    auto [entry_data, entry_size] = entry.value();
    // Owns the classes.dex bytes for the whole call; every buffer below is a
    // copy out of it, so nothing points into this memory once we return.
    std::unique_ptr<uint8_t[]> entry_guard(entry_data);

    uint32_t zip_len = readZipLength(entry_data, entry_size);
    if (zip_len == 0 || entry_size <= (size_t) zip_len + 4) {
        ELOG("in-memory dex: bad embedded zip length %u (entry size %zu)",
              zip_len, entry_size);
        return false;
    }
    const uint8_t *zip_start = entry_data + (entry_size - zip_len - 4);

    // dex number -> (buffer, size). std::map iterates in index order, which
    // is the order the buffers must be handed to ART.
    std::map<int, std::pair<std::unique_ptr<uint8_t[]>, size_t>> dexes;

    void *mem_stream = mz_stream_mem_create();
    void *zip_handle = mem_stream != nullptr ? mz_zip_create() : nullptr;
    if (mem_stream == nullptr || zip_handle == nullptr) {
        ELOG("in-memory dex: minizip alloc failed");
        mz_zip_delete(&zip_handle);
        mz_stream_mem_delete(&mem_stream);
        return false;
    }
    mz_stream_mem_set_buffer(mem_stream, (void *) zip_start, zip_len);
    mz_stream_open(mem_stream, nullptr, MZ_OPEN_MODE_READ);

    bool entry_names_ok = true;
    int32_t err = mz_zip_open(zip_handle, mem_stream, MZ_OPEN_MODE_READ);
    if (err == MZ_OK) {
        err = mz_zip_goto_first_entry(zip_handle);
        while (err == MZ_OK) {
            mz_zip_file *file_info = nullptr;
            err = mz_zip_entry_get_info(zip_handle, &file_info);
            if (err != MZ_OK || file_info == nullptr) {
                break;
            }

            int dex_number = in_memory_dex_number(file_info->filename);
            if (dex_number < 0 || dex_number > 255) {
                // e.g. a stray junkcode.dex; the on-disk path handles those.
                ELOG("in-memory dex: unexpected entry name '%s'", file_info->filename);
                entry_names_ok = false;
                break;
            }

            if (file_info->uncompressed_size > 0) {
                err = mz_zip_entry_read_open(zip_handle, 0, nullptr);
                if (err != MZ_OK) {
                    ELOG("in-memory dex: open '%s' failed: %d", file_info->filename, err);
                    break;
                }
                auto buffer = std::make_unique<uint8_t[]>(file_info->uncompressed_size);
                int32_t nread = mz_zip_entry_read(zip_handle, buffer.get(),
                                                  (int32_t) file_info->uncompressed_size);
                mz_zip_entry_close(zip_handle);
                if (nread != (int32_t) file_info->uncompressed_size) {
                    ELOG("in-memory dex: short read of '%s' (%d/" FMT_INT64_T ")",
                          file_info->filename, nread, file_info->uncompressed_size);
                    break;
                }
                dexes[dex_number] = {std::move(buffer), (size_t) file_info->uncompressed_size};
            }
            err = mz_zip_goto_next_entry(zip_handle);
        }
    } else {
        ELOG("in-memory dex: embedded zip open failed: %d", err);
    }

    bool iterate_ok = (err == MZ_END_OF_LIST);
    mz_zip_close(zip_handle);
    mz_zip_delete(&zip_handle);
    mz_stream_mem_delete(&mem_stream);

    if (!entry_names_ok || !iterate_ok || dexes.empty()) {
        ELOG("in-memory dex: zip read failed (names=%d, done=%d, count=%zu)",
              entry_names_ok, iterate_ok, dexes.size());
        return false;
    }

    // Buffer positions drive the runtime's multidex suffix, and the payload
    // was built with dexIndex == DexUtils.getDexNumber(entry name); a hole
    // would silently shift every later dex's index.
    int expect = 0;
    for (auto &kv : dexes) {
        if (kv.first != expect) {
            ELOG("in-memory dex: dex indices not contiguous (%d != %d)", kv.first, expect);
            return false;
        }
        expect++;
    }

    // ByteBuffer[] in dex-number order. ART gives the i-th buffer the runtime
    // multidex suffix that parse_dex_number turns back into i -- buffer
    // position IS the payload's dex index.
    jclass byteBufferCls = jni::FindClass(env, "java/nio/ByteBuffer");
    if (byteBufferCls == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        ELOG("in-memory dex: java/nio/ByteBuffer not found");
        return false;
    }
    jobjectArray buffers = env->NewObjectArray((jsize) dexes.size(), byteBufferCls, nullptr);
    if (buffers == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        ELOG("in-memory dex: NewObjectArray failed");
        return false;
    }

    jsize buffer_index = 0;
    for (auto &kv : dexes) {
        jobject direct_buffer = env->NewDirectByteBuffer(kv.second.first.get(),
                                                          (jlong) kv.second.second);
        if (direct_buffer == nullptr) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            ELOG("in-memory dex: NewDirectByteBuffer failed for dex %d", kv.first);
            return false;
        }
        env->SetObjectArrayElement(buffers, buffer_index++, direct_buffer);
        env->DeleteLocalRef(direct_buffer);
    }

    jclass loaderCls = jni::FindClass(env, "dalvik/system/InMemoryDexClassLoader");
    if (loaderCls == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        ELOG("in-memory dex: InMemoryDexClassLoader not found");
        return false;
    }
    jobject memLoader = jni::NewObject(env, loaderCls,
                                       "([Ljava/nio/ByteBuffer;Ljava/lang/ClassLoader;)V",
                                       buffers, targetClassLoader);
    if (env->ExceptionCheck()) env->ExceptionClear();
    if (memLoader == nullptr) {
        ELOG("in-memory dex: InMemoryDexClassLoader construction failed");
        return false;
    }

    // The buffers and the loader owning the elements must live for the whole
    // process: on some releases ART's in-memory DexFiles reference the buffer
    // memory directly (Android 10+ NonOwningMemoryRegion), and the spliced
    // elements keep pointing into the loader either way. cbde runs at most
    // once per process, so this is a single intentional leak; the buffers are
    // released from unique_ptr ownership at the same time.
    static jobject g_mem_loader_global = nullptr;
    if (g_mem_loader_global == nullptr) {
        g_mem_loader_global = env->NewGlobalRef(memLoader);
    }
    if (g_mem_loader_global == nullptr) {
        // OOM: the loader could be collected while the spliced elements still
        // point into it. Bail out before the buffers leave unique_ptr
        // ownership, so the fallback path frees them normally.
        ELOG("in-memory dex: NewGlobalRef failed");
        return false;
    }
    for (auto &kv : dexes) {
        registerShellInMemoryDex(kv.second.first.get(), kv.second.second);
        kv.second.first.release();
    }

    // Splice: append the temporary loader's elements to the target's
    // DexPathList, the same construction combineDexElement uses.
    reflect::dalvik_system_BaseDexClassLoader memBase(env, memLoader);
    jobject memPathListObj = memBase.getPathList();
    if (memPathListObj == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        ELOG("in-memory dex: temporary loader has no pathList");
        return false;
    }
    reflect::dalvik_system_DexPathList memPathList(env, memPathListObj);
    jobjectArray memElements = memPathList.getDexElements();
    if (memElements == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        ELOG("in-memory dex: temporary loader has no elements");
        return false;
    }
    jsize memSize = env->GetArrayLength(memElements);
    if (memSize <= 0) {
        ELOG("in-memory dex: no elements produced");
        return false;
    }

    reflect::dalvik_system_BaseDexClassLoader targetBase(env, targetClassLoader);
    jobject targetPathListObj = targetBase.getPathList();
    if (targetPathListObj == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        ELOG("in-memory dex: target pathList missing");
        return false;
    }
    reflect::dalvik_system_DexPathList targetPathList(env, targetPathListObj);
    jobjectArray originElements = targetPathList.getDexElements();
    if (originElements == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        ELOG("in-memory dex: target dexElements missing");
        return false;
    }
    jsize originSize = env->GetArrayLength(originElements);

    reflect::dalvik_system_DexPathList::Element element(env, nullptr);
    jclass elementClass = element.getClass();
    if (elementClass == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        ELOG("in-memory dex: DexPathList$Element not found");
        return false;
    }
    jobjectArray newElements = env->NewObjectArray(originSize + memSize, elementClass, nullptr);
    if (newElements == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        ELOG("in-memory dex: NewObjectArray failed");
        return false;
    }

    for (jsize i = 0; i < originSize; i++) {
        jobject elementObj = env->GetObjectArrayElement(originElements, i);
        env->SetObjectArrayElement(newElements, i, elementObj);
        if (elementObj != nullptr) {
            env->DeleteLocalRef(elementObj);
        }
    }
    for (jsize i = 0; i < memSize; i++) {
        jobject elementObj = env->GetObjectArrayElement(memElements, i);
        env->SetObjectArrayElement(newElements, originSize + i, elementObj);
        if (elementObj != nullptr) {
            env->DeleteLocalRef(elementObj);
        }
    }

    targetPathList.setDexElements(newElements);
    DLOGI("in-memory dex elements combined: origin=%d, in-memory=%d",
          originSize, memSize);
    return true;
}

DPT_ENCRYPT void init_app(JNIEnv *env, jclass __unused) {
    DLOGD("called!");
    clock_t start = clock();

    void *package_addr = nullptr;
    size_t package_size = 0;
    ensure_package_loaded(env, &package_addr, &package_size);

    if(!g_codeItemFileData.has_value()) {
        auto entry_data = read_zip_file_entry(package_addr, package_size, AY_OBFUSCATE(CODE_ITEM_NAME_IN_ZIP));
        if(entry_data.has_value()) {
            g_codeItemFileData = std::move(entry_data);
        }
        printTime("read codeitem data took =" , start);

    }
    else {
        DLOGD("no need read codeitem from zip");
    }

    // Plain packs carry no xixin_data at all: the dexes ride along intact in
    // the appended zip, there is nothing to restore. Skip instead of
    // dereferencing an empty optional (which would abort).
    if (g_codeItemFileData.has_value()) {
        auto [entry_data, entry_size] = g_codeItemFileData.value();
        readCodeItem((uint8_t *)entry_data, entry_size);
    }
    else {
        DLOGI("no code item payload (plain pack), skip insns restore");
    }

    if (g_use_in_memory_dex) {
        // Task 1.4: in-memory mode never writes code_cache. If the in-memory
        // combine later fails, combineDexElements writes the zip itself as
        // part of its fallback.
        DLOGI("in-memory dex mode, skip extracting %s", DEXES_ZIP_NAME);
    } else {
        pthread_mutex_lock(&g_write_dexes_mutex);
        extractDexesInNeeded(env, package_addr, package_size);
        pthread_mutex_unlock(&g_write_dexes_mutex);
    }

    release_package(package_addr, package_size);
    printTime("read package data took =" , start);
}

DPT_ENCRYPT void readCodeItem(uint8_t *data,size_t data_len) {

    if (data == nullptr || data_len < 16) {
        ELOG("xixin_data invalid: data=%p len=%zu", data, data_len);
        return;
    }

    // v4 keeps everything in the mapped payload: patchClass binary-searches the
    // class index on demand, so there is no per-dex 65536-entry table to build
    // and nothing to free at teardown.
    auto* dexCode = data::MultiDexCode::getInst();
    dexCode->init(data, data_len);

    if (!dexCode->isValid()) {
        ELOG("xixin_data rejected by init; insns will not be restored");
        return;
    }
    DLOGI("xixin_data v5 ready: version = %d, dexCount = %d, classes = %u",
          dexCode->getVersion(), dexCode->getDexCount(), dexCode->getClassCount());
}

DPT_ENCRYPT void read_shell_config(JNIEnv *env) {
    void *package_addr = nullptr;
    size_t package_size = 0;
    ensure_package_loaded(env, &package_addr, &package_size);

    auto entry = read_zip_file_entry(package_addr, package_size , AY_OBFUSCATE(SHELL_CONFIG_IN_ZIP));
    if(entry.has_value()) {
        auto [entry_data, entry_size] = entry.value();
        std::unique_ptr<uint8_t[]> entry_guard(entry_data);
        if(entry_size > 0) {
            reflect::android_app_ActivityThread activityThread(env);
            jobject mBoundApplicationObj = activityThread.getBoundApplication();
            if (mBoundApplicationObj == nullptr) {
                ELOG("bound application is null");
                release_package(package_addr, package_size);
                return;
            }

            reflect::android_app_ActivityThread::AppBindData appBindData(env, mBoundApplicationObj);
            jobject appInfoObj = appBindData.getAppInfo();
            if (appInfoObj == nullptr) {
                ELOG("app info is null");
                release_package(package_addr, package_size);
                return;
            }

            reflect::android_content_pm_ApplicationInfo applicationInfo(env, appInfoObj);
            jstring packageNameJstr = applicationInfo.getPackageName();
            if (packageNameJstr == nullptr) {
                ELOG("package name is null");
                release_package(package_addr, package_size);
                return;
            }

            const char *packageNameChs = env->GetStringUTFChars(packageNameJstr, nullptr);
            if (packageNameChs == nullptr || packageNameChs[0] == '\0') {
                ELOG("package name is empty");
                if (packageNameChs != nullptr) {
                    env->ReleaseStringUTFChars(packageNameJstr, packageNameChs);
                }
                release_package(package_addr, package_size);
                return;
            }

            std::string packageName(packageNameChs);
            env->ReleaseStringUTFChars(packageNameJstr, packageNameChs);

            /* ── 配置解密材料：由证书派生链现算 ─────────────────────────
             *
             * material = [aes_key(32) || iv(16)]，与段密钥共用 seed 与证书，
             * 但 master 不含 CRC32(.text)（配置只有一份，跨 ABI 必须一致）。
             * 逐字节契约见 docs/交接文档-v1.3.2.md §2.2。
             * 产物里不存在任何密钥材料 —— 不要改为读取某个符号。
             *
             * ⚠️ 时序：本函数在 JNI_OnLoad 里，晚于 init_array 的 .bitcode 解密，
             *    但两者都独立算 master（kl_compute_master 每次现算，不缓存），
             *    因此不依赖彼此的执行顺序。 */
            Dl_info cfg_info;
            std::string cfg_so_path;
            if (dladdr((const void *) read_shell_config, &cfg_info) && cfg_info.dli_fname != nullptr) {
                cfg_so_path.assign(cfg_info.dli_fname);
            }

            dpt_cert_t cfg_cert;
            std::string cfg_apk;
            {
                char apk_buf[512] = {0};
                if (dpt_kl_locate_apk(cfg_so_path.c_str(), apk_buf, sizeof(apk_buf)) != 0) {
                    ELOG("config: locate apk failed");
                    release_package(package_addr, package_size);
                    return;
                }
                cfg_apk.assign(apk_buf);
            }
            if (dpt_cert_first_signer(cfg_apk.c_str(), &cfg_cert) != 0) {
                ELOG("config: extract cert failed");
                release_package(package_addr, package_size);
                return;
            }

            uint8_t cfg_material[DPT_KL_CONFIG_MATERIAL_LEN];
            int cfg_rc = dpt_kl_derive_config_material(
                    cfg_cert.der, cfg_cert.der_len,
                    packageName.c_str(), packageName.size(),
                    cfg_so_path.c_str(), cfg_material);
            dpt_cert_free(&cfg_cert);
            if (cfg_rc != 0) {
                ELOG("config: derive material failed rc=%d", cfg_rc);
                memset(cfg_material, 0, sizeof(cfg_material));
                release_package(package_addr, package_size);
                return;
            }

            uint8_t aes_key_buf[32];
            uint8_t iv[16];
            memcpy(aes_key_buf, cfg_material, 32);
            memcpy(iv, cfg_material + 32, 16);
            memset(cfg_material, 0, sizeof(cfg_material));

            memcpy(g_shell_config.aes_key, aes_key_buf, sizeof(g_shell_config.aes_key));

            std::vector<uint8_t> indata(entry_data, entry_data + entry_size);
            auto decrypted_data = aes_cbc_decrypt(aes_key_buf, 256, iv, indata.data(), entry_size);
            if (decrypted_data.empty()) {
                ELOG("decrypt shell config failed");
                memset(aes_key_buf, 0, sizeof(aes_key_buf));
                memset(iv, 0, sizeof(iv));
                release_package(package_addr, package_size);
                return;
            }
            /* 用完即擦：aes_key 还要留给运行期解密 dex 载荷（g_shell_config.aes_key），
             * 但栈上这份副本没有保留价值，多留一刻就多一个 dump 窗口。 */
            memset(aes_key_buf, 0, sizeof(aes_key_buf));
            memset(iv, 0, sizeof(iv));

            {
                std::string jsonStr = std::string(decrypted_data.begin(), decrypted_data.end());
                DLOGD("raw config: '%s'", jsonStr.c_str());

                // 极简字段提取（common/dpt_json.h），取代 nlohmann/json.hpp。
                // 为什么换：json.hpp 是 22,875 行的通用库，而这里只读 8 个
                // 扁平字段，模板实例化实测占 arm64 产物 ~149 KB。
                //
                // ⚠️ 行为必须与旧实现一致：旧代码是
                //      try { auto j = parse(s); 逐字段赋值 } catch { ELOG }
                //    即【解析失败 → 所有字段保持默认值】（赋值全在 parse 之后）。
                //    若只做逐字段扫描，截断的 JSON 会把前半段当有效值，
                //    与旧行为不符（对拍测试抓出过）。故先整份校验。
                if (!json::is_valid_object(jsonStr)) {
                    ELOG("parse shell config failed: invalid json");
                } else {
                    const char *keyAppName = AY_OBFUSCATE("app_name");
                    const char *keyAcfName = AY_OBFUSCATE("acf_name");
                    const char *keyJniClsName = AY_OBFUSCATE("jni_cls_name");
                    const char *keyAppSignSha256 = AY_OBFUSCATE("app_sign_sha256");
                    const char *keyDexSign = AY_OBFUSCATE("dex_sign");
                    const char *keyJunkClsName = AY_OBFUSCATE("junk_cls_name");
                    const char *keyRiskCheckFlags = AY_OBFUSCATE("risk_check_flags");
                    const char *keyUseInMemoryDex = AY_OBFUSCATE("use_inmemory_dex");
                    const char *keyStubSeed = AY_OBFUSCATE("stub_seed");
                    g_shell_config.application_name = json::get_string(jsonStr, keyAppName, "");
                    g_shell_config.application_component_factory = json::get_string(jsonStr, keyAcfName, "");
                    g_shell_config.jni_class_name = json::get_string(jsonStr, keyJniClsName, "");
                    g_shell_config.app_sign_sha256 = json::get_string(jsonStr, keyAppSignSha256, "");
                    g_shell_config.dex_sign = json::get_string(jsonStr, keyDexSign, "");
                    g_shell_config.junk_class_name = json::get_string(jsonStr, keyJunkClsName, "");
                    g_shell_config.risk_check_flags = json::get_uint(jsonStr, keyRiskCheckFlags, 0);
                    g_shell_config.use_inmemory_dex = json::get_bool(jsonStr, keyUseInMemoryDex, false);
                    /* stub_seed：64 位种子，用 16 进制字符串传（dpt_json 的
                     * get_uint 只到 32 位，拆高低位两个键既绕又难校验）。
                     * 空串 = 未启用联动（桩自己用字面量，行为与改动前一致）。 */
                    {
                        std::string hex = json::get_string(jsonStr, keyStubSeed, "");
                        g_shell_config.stub_seed = 0;
                        if (hex.size() == 16) {
                            bool ok = true;
                            uint64_t v = 0;
                            for (char c : hex) {
                                int d;
                                if (c >= '0' && c <= '9') d = c - '0';
                                else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
                                else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
                                else { ok = false; break; }
                                v = (v << 4) | (uint64_t) d;
                            }
                            if (ok) g_shell_config.stub_seed = v;
                        } else if (!hex.empty()) {
                            ELOG("stub_seed 形态非法（需 16 位 hex）: %s", hex.c_str());
                        }
                    }

                    DLOGD("application_name = %s", g_shell_config.application_name.c_str());
                    DLOGD("application_component_factory = %s", g_shell_config.application_component_factory.c_str());
                    DLOGD("jni_class_name = %s", g_shell_config.jni_class_name.c_str());
                    DLOGD("app_sign_sha256 = %s", g_shell_config.app_sign_sha256.c_str());
                    DLOGD("dex_sign = %s", g_shell_config.dex_sign.c_str());
                    DLOGD("junk_class_name = %s", g_shell_config.junk_class_name.c_str());
                    DLOGD("risk_check_flags = 0x%x", g_shell_config.risk_check_flags);
                    DLOGD("use_inmemory_dex = %d", g_shell_config.use_inmemory_dex ? 1 : 0);
                }
            }
        }
    }

    release_package(package_addr, package_size);

    // Decide the dex loading mode once, before anything can call cbde/ia.
    // On-disk is the default; in-memory is opt-in (--use-inmemory-dex or the
    // use_inmemory_dex config key). In-memory needs the multidex location
    // suffix that ART only gives buffer-array loaders from Android 10 on; on
    // older releases every buffer would parse as dex 0 and the wrong payload
    // would be restored. A parse failure above leaves the flag false, i.e. the
    // safe on-disk path.
    g_use_in_memory_dex = g_shell_config.use_inmemory_dex
            && android_get_device_api_level() >= __ANDROID_API_Q__;
    DLOGI("in-memory dex mode: %s (api=%d, requested=%d)",
          g_use_in_memory_dex ? "on" : "off",
          android_get_device_api_level(),
          g_shell_config.use_inmemory_dex ? 1 : 0);
}


void veritySignature(JNIEnv *env) {
    if (!g_shell_config.app_sign_sha256.empty()) {
        jobject application = android_app_ActivityThread::currentApplication(env);

        verifyAppSignature(env, application, g_shell_config.app_sign_sha256.c_str());
    }
}

/* ── 加载配套 so（libnc.so）─────────────────────────────────────────
 *
 * 2026-12-08：让壳成为"运行的必要条件"而不是"可选的容器"。
 *
 * 背景：壳原来的问题是——删掉壳，业务照跑（只是 dex 变明文）。
 * 那壳的 constructor 防御（sig_check 等）就永远不执行。
 *
 * 解法：壳在这里主动加载 libnc.so。nc 的 constructor 随即执行，
 * 它的签名校验/环境检测全部生效。
 *
 * ⚠️ 为什么在 JNI_OnLoad 而不是 init_dpt()：
 *   init_dpt() 是 __attribute__((constructor))，跑在 so 刚 dlopen 时，
 *   那时 ART 未必完全就绪、且没有任何 Java 上下文。
 *   JNI_OnLoad 时 ART 已起、env 可用 → 调 System.loadLibrary 安全。
 *   顺序：init_array(解密 .bitcode) → JNI_OnLoad(本函数) → 业务代码。
 *
 * ⚠️ 失败不阻断（返回 void）：nc 可能因为本包没勾相关模块而不存在，
 *   那不是错误。但若 nc 存在而加载失败，nc 自己的 constructor 不会跑，
 *   攻击者就绕过了它 —— 所以失败要打日志（ELOG，release 也保留）。
 */
/* dpt_peer_verify.c：启用 DPT_EXPECT_NC 时做存在性+SHA256 校验
 *
 * ⚠️⚠️ 必须 extern "C"：本文件是 C++，被调方是 C。
 *    不加会被 mangling 成 _Z19dpt_peer_verify_ncPKcS0_S0_，
 *    链接期报 undefined symbol（CI 实测）。
 *    与壳里 ncg_strkey 的同类教训一致（AGENTS 记过）。 */
extern "C" int dpt_peer_verify_nc(const char *so_path,
                                  const char *native_lib_dir,
                                  const char *expect_name);

/* ── 定位配套 so 的【绝对路径】（2026-12-09）─────────────────────────
 *
 * 为什么必须走绝对路径：实测 JNI_OnLoad 里调 System.loadLibrary("nc")
 * 必然失败 ——
 *
 *   nativeloader: Load libnc.so using APEX ns com_android_art
 *                 for caller /apex/com.android.art/javalib/core-oj.jar
 *                 → dlopen failed: library "libnc.so" not found
 *
 * 根因：System.loadLibrary 按【调用栈上的 classloader】决定 namespace。
 * 壳的 JNI_OnLoad 由 ART 直接回调，栈上只有 core-oj.jar，于是走 ART 自己
 * 的 APEX namespace —— 那里没有 App 的 libnc.so。
 *
 * 所以改成按候选路径逐个 open 探测，找到就 dlopen(绝对路径)。
 * 布局差异是本函数存在的理由（别想当然）：
 *   壳   ：<dataDir>/dpt-libs/<abi>/libxixin.so      （dpt 自己解压的位置）
 *   业务 ：<dataDir>/../lib/<abi>/libnc.so           （系统从 APK 解压的位置）
 * 两者目录不同 —— 这也是 dpt_peer_verify.c 的"so 同目录回落"找不到的原因。
 *
 * 返回 true 表示找到并成功 dlopen。 */
static bool try_dlopen_once(const std::string &path, const char **err)
{
    void *h = dlopen(path.c_str(), RTLD_NOW);
    if (h == nullptr) {
        const char *e = dlerror();
        if (err != nullptr) *err = e ? e : "unknown";
        return false;
    }
    /* 故意不 dlclose：这是常驻依赖，提前卸载会让 nc 的 constructor 白跑，
     * 且其 JNI 注册表里的函数指针会失效。 */
    return true;
}

/* ── 候选路径的来源（实测驱动的两条，别再加"我觉得应该在这"的猜测）──
 *
 * 真机实测的布局差异（这是本函数存在的全部理由）：
 *   壳   : /data/user/0/<pkg>/dpt-libs/<abi>/libxixin.so     ← dpt 自己解压的
 *   业务 : /data/app/~~<hash>==/<pkg>-<hash>==/lib/<abi>/libnc.so  ← 系统从 APK 解压
 *
 * ⚠️⚠️ 两条路径【没有共同的推导关系】—— 一个是 data 分区、一个是 /data/app
 *    的哈希挂载点。所以不能像最初设想的那样"从壳路径往上退两级拼 lib/"。
 *    实测（真机 nativeloader 日志）确认了这一点。
 *
 * 因此用两条独立策略：
 *   ① /proc/self/maps 里找（nc 已经被业务路径加载过时最可靠）
 *   ② 从 APK 路径推：<apkDir>/../lib/<abi>/libnc.so
 *      APK 在 /data/app/~~X==/<pkg>-Y==/base.apk，
 *      其同级 ../lib/<abi>/ 就是 nativeLibraryDir。 */
static bool find_peer_in_maps(const char *libName, std::string *out)
{
    FILE *f = fopen("/proc/self/maps", "re");
    if (f == nullptr) return false;
    char line[512];
    bool found = false;
    while (fgets(line, sizeof(line), f) != nullptr) {
        char *p = strstr(line, libName);
        if (p == nullptr) continue;
        /* 行格式: addr perms offset dev inode path
         * 取最后一个空格之后的绝对路径 */
        char *slash = strchr(p, '/');
        if (slash == nullptr) continue;
        char *nl = strchr(slash, '\n');
        if (nl != nullptr) *nl = '\0';
        out->assign(slash);
        found = true;
        break;
    }
    fclose(f);
    return found;
}

/* 从 APK 目录推 nativeLibraryDir：<...>/base.apk → <...>/../lib/<abi>/ */
static bool find_peer_by_apk(const char *soPath, const char *libName, std::string *out)
{
    if (soPath == nullptr || soPath[0] == '\0') return false;
    char apk[512] = {0};
    if (dpt_kl_locate_apk(soPath, apk, sizeof(apk)) != 0) return false;

    std::string a(apk);
    size_t slash = a.rfind('/');                 /* <apkDir>/base.apk */
    if (slash == std::string::npos) return false;
    std::string apkDir = a.substr(0, slash);     /* /data/app/~~X==/<pkg>-Y== */

    /* abi 名从壳路径取（dpt-libs/<abi>/libxixin.so） */
    std::string self(soPath);
    size_t s1 = self.rfind('/');
    if (s1 == std::string::npos) return false;
    std::string abiDir = self.substr(0, s1);
    std::string abiName = abiDir.substr(abiDir.rfind('/') + 1);

    /* apkDir 的上一级是 /data/app/~~X==，再拼 <pkg>-Y==/lib/<abi> 不行
     * —— 我们要的是 apkDir 自己的同级 lib/。 */
    std::string cand = apkDir + "/lib/" + abiName + "/" + libName;
    if (access(cand.c_str(), R_OK) == 0) { out->assign(cand); return true; }
    /* 兜底：某些布局把 libs 放在 apkDir 之外的祖辈目录 */
    std::string up = apkDir;
    size_t s2 = up.rfind('/');
    if (s2 != std::string::npos) up = up.substr(0, s2);
    cand = up + "/lib/" + abiName + "/" + libName;
    if (access(cand.c_str(), R_OK) == 0) { out->assign(cand); return true; }
    return false;
}

static bool load_peer_absolute(const char *soname)
{
    std::string libName = std::string("lib") + soname + ".so";
    std::string path;
    const char *lastErr = "not found";

    /* ① /proc/self/maps：nc 已被业务路径加载过 */
    if (find_peer_in_maps(libName.c_str(), &path)) {
        if (try_dlopen_once(path, &lastErr)) {
            DLOGI("load_peer: dlopen(maps:%s) ok", path.c_str());
            return true;
        }
        ELOG("load_peer: dlopen(maps:%s) failed: %s", path.c_str(), lastErr);
    }

    /* ② 从 APK 路径推 nativeLibraryDir */
    Dl_info info;
    std::string self;
    if (dladdr((const void *) load_peer_absolute, &info) && info.dli_fname != nullptr) {
        self.assign(info.dli_fname);
    }
    if (!self.empty()) {
        if (find_peer_by_apk(self.c_str(), libName.c_str(), &path)) {
            if (try_dlopen_once(path, &lastErr)) {
                DLOGI("load_peer: dlopen(apk-relative:%s) ok", path.c_str());
                return true;
            }
            ELOG("load_peer: dlopen(%s) failed: %s", path.c_str(), lastErr);
        }
        /* ③ 壳同目录（定制布局 / 打包时把 nc 放一起的情形） */
        size_t s1 = self.rfind('/');
        if (s1 != std::string::npos) {
            std::string cand = self.substr(0, s1) + "/" + libName;
            if (access(cand.c_str(), R_OK) == 0) {
                if (try_dlopen_once(cand, &lastErr)) {
                    DLOGI("load_peer: dlopen(self-dir:%s) ok", cand.c_str());
                    return true;
                }
                ELOG("load_peer: dlopen(%s) failed: %s", cand.c_str(), lastErr);
            }
        }
    }
    ELOG("load_peer: no candidate worked for %s", libName.c_str());
    return false;
}

static bool load_peer_lib(JNIEnv *env, const char *soname)
{
    if (env == nullptr || soname == nullptr) return false;

    /* ① 先试绝对路径 —— 这是能工作的路径（原因见 load_peer_absolute 上方） */
    if (load_peer_absolute(soname)) return true;

    /* ② 兜底：旧的 System.loadLibrary。实测在 JNI_OnLoad 里走 APEX ns
     *    必然失败，但保留它以免在别的加载时机（如后续改到 attachBaseContext
     *    之后调用）反而丢了一条可用路径。 */
    jclass sysCls = env->FindClass("java/lang/System");
    if (sysCls == nullptr) {
        env->ExceptionClear();
        ELOG("load_peer_lib: FindClass(System) failed");
        return false;
    }

    jmethodID load = env->GetStaticMethodID(
            sysCls, "loadLibrary", "(Ljava/lang/String;)V");
    if (load == nullptr) {
        env->ExceptionClear();
        ELOG("load_peer_lib: GetStaticMethodID(loadLibrary) failed");
        return false;
    }

    jstring name = env->NewStringUTF(soname);
    if (name == nullptr) {
        env->ExceptionClear();
        return false;
    }

    env->CallStaticVoidMethod(sysCls, load, name);

    /* System.loadLibrary 失败会抛 UnsatisfiedLinkError —— 必须清掉，
     * 否则异常会冒到 JNI_OnLoad 的调用方（ART），可能影响壳自身初始化。 */
    bool ok = true;
    if (env->ExceptionCheck()) {
        env->ExceptionDescribe();   /* 只在 logcat 打，不进控制流 */
        env->ExceptionClear();
        ok = false;
    }

    env->DeleteLocalRef(name);
    env->DeleteLocalRef(sysCls);
    return ok;
}

DPT_ENCRYPT JNIEXPORT jint JNI_OnLoad(JavaVM *vm, void *) {

    JNIEnv *env = nullptr;
    if (vm->GetEnv((void **) &env, JNI_VERSION_1_6) != JNI_OK) {
        DLOGF("GetEnv() fail!");
        return JNI_ERR;
    }

    read_shell_config(env);

    antiRisk();

    if (registerNativeMethods(env) == JNI_FALSE) {
        DLOGF("register native methods fail!");
        return JNI_ERR;
    }

    /* ⚠️ 必须在 registerNativeMethods 之后：先让壳自身可用，再拉配套 so。 */
    /* ── 配套 so（libnc.so）的加载与强制校验（2026-12-08）────────────
     *
     * 分两种情况：
     *
     * A) 消费方在编壳时传了 -DDPT_EXPECT_NC=1（dpt_peer_verify.c）：
     *    说明本包【必须】带 nc。此时：
     *      ① 先校验 libnc.so 存在且 SHA256 与编译期常量一致
     *      ② 不符 → fail-closed（_exit，不给 hook 机会）
     *      ③ 通过 → 加载
     *    → 攻击者「删掉 so 就绕过」这条路被堵死。
     *
     * B) 未传（单独用 dpt 的用户）：
     *    用现成标志 stub_seed != 0 做软判据 —— 只在勾了联动时才尝试加载，
     *    避免无条件 loadLibrary 产生的 logcat 噪音（dlopen failed 栈）。
     *
     * ⚠️ 为什么 A 用 _exit 而不是 abort()：
     *    abort 可被 hook（改 PLT / patch 指令）后继续执行；
     *    _exit 走 exit_group 系统调用，配合 sig_check.c 的内联 svc 思路，
     *    攻击者需要 hook 系统调用才能拦住 —— 成本高得多。
     *    这里仍用 libc 的 _exit 而非裸 svc：本文件在 .text（非 DPT_ENCRYPT），
     *    引入裸 svc 会重复 nox 已有的实现，收益不成比例。
     */
    {
        /* 自身路径：dladdr 拿（与 read_shell_config 同一手法） */
        char self_so[256] = {0};
        Dl_info self_info;
        if (dladdr((const void *) load_peer_lib, &self_info)
                && self_info.dli_fname != nullptr) {
            size_t sn = strlen(self_info.dli_fname);
            if (sn > 0 && sn < sizeof(self_so)) {
                memcpy(self_so, self_info.dli_fname, sn + 1);
            }
        }

        /* nativeLibraryDir：从自身路径回溯 —— 壳通常解压在
         * dataDir/dpt-libs/<abi>/，而系统把 APK 的 lib/<abi>/ 解压到
         * dataDir/lib/<abi>/。两者不同目录，所以这里不能靠回溯，
         * 改由 peer_verify 在 native_lib_dir=NULL 时回落到
         * 「so 同目录」与「APK 内条目」两条路。
         *
         * 注：把 nativeLibraryDir 从 Java 传进来是更稳的做法，
         * 但那要改 JniBridge 的接口（新增一个 setter），
         * 属于下一步；当前先让 NULL 回落生效。 */
        int vr = dpt_peer_verify_nc(self_so[0] ? self_so : NULL, NULL, "libnc.so");
        /* 未启用 DPT_EXPECT_NC 时空实现恒返回 0 —— 此时靠 stub_seed 判断 */
        if (vr != 0) {
            /* 启用且校验失败：本包必须有 nc 却没有 / 不匹配 → 拒绝运行 */
            ELOG("peer lib(nc) verify FAILED (rc=%d) — fail-closed", vr);
            _exit(1);
        }

        if (g_shell_config.stub_seed != 0 || vr == 0) {
            /* vr==0 且未启用：按 stub_seed 决定是否加载（见上 B） */
            if (g_shell_config.stub_seed != 0) {
                if (!load_peer_lib(env, "nc")) {
                    ELOG("peer lib(nc) not loaded — its constructor defence will NOT run");
                }
            } else {
                DLOGI("stub_seed=0 → 本包未启用 nc 联动，跳过 loadLibrary(nc)");
            }
        }
    }

    DLOGI("called!");
    return JNI_VERSION_1_6;
}

JNIEXPORT void JNI_OnUnload(__unused JavaVM* vm,__unused void* reserved) {
    DLOGI("called!");
}