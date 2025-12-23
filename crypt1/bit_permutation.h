#ifndef BIT_PERMUTATION_H
#define BIT_PERMUTATION_H

#include <vector>
#include <cstdint>
#include <stdexcept>

enum class BitIndexing {
    LSB_FIRST,
    MSB_FIRST
};

enum class StartIndex {
    ZERO,
    ONE
};

class BitPermutation {
public:
    static std::vector<uint8_t> permute(
        const std::vector<uint8_t>& input,
        const std::vector<size_t>& permutation_rule,
        BitIndexing bit_indexing,
        StartIndex start_index);
    
private:
    static bool getBit(const std::vector<uint8_t>& data, size_t bit_pos, BitIndexing indexing);
    static void setBit(std::vector<uint8_t>& data, size_t bit_pos, bool value, BitIndexing indexing);
};

#endif