// Standalone unit test. This object is never linked into the record target.
#include "FuzzerExtFunctions.h"
#include "FuzzerMutate.h"
#include <cassert>

static unsigned calls;

static size_t fixture(uint8_t *, size_t size, size_t, unsigned) {
  // First dispatch retries once and accepts. The second exhausts 100 calls.
  return ++calls == 2 ? size : 0;
}

int main() {
  fuzzer::ExternalFunctions functions;
  fuzzer::EF = &functions;
  functions.LLVMFuzzerCustomMutator = fixture;
  fuzzer::Random random(1);
  fuzzer::FuzzingOptions options;
  fuzzer::MutationDispatcher dispatcher(random, options);
  uint8_t data[] = {0, 0, 0, 3, 23, 13, 2, 0, 0, 0, 1, 1, 0, 0};
  assert(dispatcher.Mutate(data, sizeof(data), sizeof(data)) == sizeof(data));
  assert(calls == 2);
  assert(dispatcher.Mutate(data, sizeof(data), sizeof(data)) == 1);
  assert(calls == 102 && data[0] == ' ');
}
