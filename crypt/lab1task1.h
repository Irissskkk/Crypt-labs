#ifndef LAB1TASK1_H
#define LAB1TASK1_H

#include <vector>
#include <cstdint>

class BitPermutator {
public:
    std::vector<uint8_t> permuteBits(const std::vector<uint8_t>& data, const std::vector<int>& permutation_rule, bool lsb_first = true, bool start_index_zero = true) const;

    bool validatePermutationRule(const std::vector<int>& permutation_rule, size_t total_bits,bool start_index_zero = true) const;

private:
    std::vector<int> bytesToBits(const std::vector<uint8_t>& data, bool lsb_first) const;
    std::vector<uint8_t> bitsToBytes(const std::vector<int>& bits, bool lsb_first) const;
    std::vector<int> adjustPermutationRule(const std::vector<int>& rule, bool start_index_zero) const;
    std::vector<int> applyPermutation(const std::vector<int>& bits, const std::vector<int>& rule) const;
};

#endif // LAB1TASK1_H