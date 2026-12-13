// Counter-only control. No Rust target, crypto, generated inputs or new features.
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <thread>

static unsigned calls, mutations;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (++calls > 5) std::_Exit(90);
    if (size == 0) {
        std::fprintf(stderr, "callback %u empty\n", calls);
        return 0;
    }
    for (const char *name : {"A", "B", "C"}) {
        uint8_t saved[14];
        std::ifstream f(name, std::ios::binary);
        if (size == sizeof saved && f.read(reinterpret_cast<char *>(saved), size)
                && !std::memcmp(data, saved, size)) {
            std::fprintf(stderr, "callback %u fixture %s\n", calls, name);
            return 0;
        }
    }
    std::_Exit(91);
}

extern "C" size_t LLVMFuzzerCustomMutator(uint8_t *, size_t size, size_t, unsigned) {
    if (++mutations != 1) std::_Exit(92);
    std::this_thread::sleep_for(std::chrono::milliseconds(1150));
    std::filesystem::copy_file("B", "corpus/B");
    std::filesystem::copy_file("C", "corpus/C");
    std::fprintf(stderr, "mutator 1 unchanged, added B and C\n");
    return size;
}
