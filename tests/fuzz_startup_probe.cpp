/* Supervisor regression probe. Exercise a startup hang or a genuine ASan
 * failure without invoking any library API.
 */
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <unistd.h>

/* Deliberately lose the allocation at function return. The volatile store
 * keeps it observable in optimized builds; no library API is involved. */
__attribute__((noinline)) static void leak_fixture() {
  auto *bytes = new uint8_t[47];
  static_cast<volatile uint8_t *>(bytes)[0] = 1;
}

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
  if (std::getenv("SHELLCLAVE_STARTUP_PROBE_LEAK")) {
    leak_fixture();
    return 0;
  }
  if (std::getenv("SHELLCLAVE_STARTUP_PROBE_ASAN")) {
    // Deliberate out-of-bounds store in an instrumentation fixture. Keep
    // the index runtime-dependent so optimization cannot remove the test.
    volatile size_t index = 1;
    auto *bytes = new uint8_t[1];
    static_cast<volatile uint8_t *>(bytes)[index] = 0;
    delete[] bytes;
    return 0;
  }
  const char *ready = std::getenv("SHELLCLAVE_STARTUP_PROBE_READY");
  if (!ready)
    return 1;
  FILE *stream = std::fopen(ready, "w");
  if (!stream)
    return 1;
  if (std::fputs("ready", stream) < 0) {
    std::fclose(stream);
    return 1;
  }
  if (std::fclose(stream) != 0)
    return 1;
  for (;;)
    pause();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *, size_t) { return 0; }
