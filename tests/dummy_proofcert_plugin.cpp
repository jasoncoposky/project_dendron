#include <cstdint>
#include <cstdio>
#include <cstdlib>

namespace {

__attribute__((constructor)) void dendron_dummy_plugin_on_load() {
    const char* canary = std::getenv("DENDRON_DUMMY_PLUGIN_CANARY_PATH");
    if (canary != nullptr && canary[0] != '\0') {
        if (FILE* f = std::fopen(canary, "wb")) {
            std::fputs("loaded\n", f);
            std::fclose(f);
        }
    }
}

}  // namespace

extern "C" int32_t dendron_dummy_plugin_answer(void) {
    return 4242;
}
