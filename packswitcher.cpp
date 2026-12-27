// PackSwitcher - stage 1: probe pack functions (MCPE 26.71, arm64), no external libraries
#include <jni.h>
#include <link.h>
#include <pthread.h>
#include <sys/mman.h>
#include <unistd.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <android/log.h>

#define LOG_PATH "/sdcard/Android/data/com.mojang.minecraftpe/files/packswitcher.log"
#define LOG(...) do { \
    __android_log_print(ANDROID_LOG_INFO, "PackSwitcher", __VA_ARGS__); \
    if (FILE* f = fopen(LOG_PATH, "a")) { fprintf(f, __VA_ARGS__); fputc('\n', f); fclose(f); } \
} while (0)

struct Probe {
    uintptr_t rva;
    const char* name;
    void* trampoline;   // offset 16, used by probe_common
    int count;
};

static Probe gProbes[] = {
    {0x933f598,  "getPackStackIndexOfResource", nullptr, 0},
    {0x11b36e4c, "RefreshQueue::reloadUserPacks", nullptr, 0},
    {0x11b36a70, "RefreshQueue::refreshPacks", nullptr, 0},
    {0xc746e3c,  "RepositoryLoading::reloadUserPacks", nullptr, 0},
};

// regs[0..8] = x0..x8
extern "C" __attribute__((visibility("hidden"))) void probe_hit(Probe* p, const uint64_t* regs) {
    if (__atomic_fetch_add(&p->count, 1, __ATOMIC_RELAXED) < 10) {
        LOG("%s x0=%llx x1=%llx x8=%llx", p->name, (unsigned long long)regs[0],
            (unsigned long long)regs[1], (unsigned long long)regs[8]);
    }
}

// x16 = Probe*. Saves argument registers, logs, restores, continues the original.
extern "C" void probe_common();
asm(R"(
    .text
    .p2align 2
    .hidden probe_common
    .global probe_common
probe_common:
    stp x29, x30, [sp, #-16]!
    sub sp, sp, #208
    stp x0, x1, [sp, #0]
    stp x2, x3, [sp, #16]
    stp x4, x5, [sp, #32]
    stp x6, x7, [sp, #48]
    stp x8, x16, [sp, #64]
    stp q0, q1, [sp, #80]
    stp q2, q3, [sp, #112]
    stp q4, q5, [sp, #144]
    stp q6, q7, [sp, #176]
    mov x0, x16
    mov x1, sp
    bl probe_hit
    ldp q0, q1, [sp, #80]
    ldp q2, q3, [sp, #112]
    ldp q4, q5, [sp, #144]
    ldp q6, q7, [sp, #176]
    ldp x8, x16, [sp, #64]
    ldp x6, x7, [sp, #48]
    ldp x4, x5, [sp, #32]
    ldp x2, x3, [sp, #16]
    ldp x0, x1, [sp, #0]
    add sp, sp, #208
    ldp x29, x30, [sp], #16
    ldr x17, [x16, #16]
    br x17
)");

static bool pcRelative(uint32_t w) {
    return (w & 0x1F000000) == 0x10000000 ||  // adr, adrp
           (w & 0x7C000000) == 0x14000000 ||  // b, bl
           (w & 0xFF000000) == 0x54000000 ||  // b.cond
           (w & 0x7C000000) == 0x34000000 ||  // cbz, cbnz, tbz, tbnz
           (w & 0x3B000000) == 0x18000000;    // ldr literal
}

static void put64(uint32_t* at, uint64_t v) { memcpy(at, &v, 8); }

static bool hook(Probe& p, uint32_t* target) {
    for (int i = 0; i < 4; i++) {
        if (pcRelative(target[i])) { LOG("%s: cannot hook (insn %d = %08x)", p.name, i, target[i]); return false; }
    }
    auto* mem = (uint32_t*)mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) return false;

    uint32_t* stub = mem;          // 8 words
    uint32_t* tramp = mem + 8;     // 8 words
    stub[0] = 0x58000090;          // ldr x16, [pc+16]
    stub[1] = 0x580000B1;          // ldr x17, [pc+20]
    stub[2] = 0xD61F0220;          // br x17
    stub[3] = 0xD503201F;          // nop
    put64(stub + 4, (uint64_t)&p);
    put64(stub + 6, (uint64_t)&probe_common);

    memcpy(tramp, target, 16);
    tramp[4] = 0x58000051;         // ldr x17, [pc+8]
    tramp[5] = 0xD61F0220;         // br x17
    put64(tramp + 6, (uint64_t)(target + 4));

    mprotect(mem, 4096, PROT_READ | PROT_EXEC);
    __builtin___clear_cache((char*)mem, (char*)mem + 64);
    p.trampoline = tramp;

    uintptr_t page = (uintptr_t)target & ~(uintptr_t)(getpagesize() - 1);
    size_t len = (uintptr_t)target + 16 - page;
    if (mprotect((void*)page, len, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) return false;
    uint32_t patch[4] = {0x58000051, 0xD61F0220, 0, 0};
    put64(patch + 2, (uint64_t)stub);
    memcpy(target, patch, 16);
    __builtin___clear_cache((char*)target, (char*)target + 16);
    mprotect((void*)page, len, PROT_READ | PROT_EXEC);
    return true;
}

static uintptr_t gBase = 0;

static int findGame(dl_phdr_info* info, size_t, void*) {
    if (info->dlpi_name && strstr(info->dlpi_name, "libminecraftpe.so")) {
        gBase = info->dlpi_addr;
        return 1;
    }
    return 0;
}

static void* install(void*) {
    while (!dl_iterate_phdr(findGame, nullptr)) usleep(1000);
    LOG("base=%llx", (unsigned long long)gBase);
    for (Probe& p : gProbes) {
        LOG("hook %s -> %s", p.name, hook(p, (uint32_t*)(gBase + p.rva)) ? "ok" : "failed");
    }
    return nullptr;
}

extern "C" JNIEXPORT jint JNI_OnLoad(JavaVM*, void*) {
    pthread_t t;
    if (pthread_create(&t, nullptr, install, nullptr) == 0) pthread_detach(t);
    return JNI_VERSION_1_6;
}
