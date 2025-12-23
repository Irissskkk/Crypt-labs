#include "lab1task1.h"
#include <stdexcept>
#include <algorithm>

std::vector<uint8_t> BitPermutator::permuteBits(const std::vector<uint8_t>& data, const std::vector<int>& permutation_rule, bool lsb_first, bool start_index_zero) const {
    if (data.empty() || permutation_rule.empty()) {
        return {};
    }
    std::vector<int> bits = bytesToBits(data, lsb_first);
    
    if (!validatePermutationRule(permutation_rule, bits.size(), start_index_zero)) {
        throw std::invalid_argument("Некорректное правило перестановки");
    }
    
    std::vector<int> adjusted_rule = adjustPermutationRule(permutation_rule, start_index_zero);
    
    std::vector<int> permuted_bits = applyPermutation(bits, adjusted_rule);
    
    return bitsToBytes(permuted_bits, lsb_first);
}

bool BitPermutator::validatePermutationRule(const std::vector<int>& permutation_rule, size_t total_bits, bool start_index_zero) const {
    if (permutation_rule.empty()) {
        return false;
    }

    int min_index = start_index_zero ? 0 : 1;
    int max_index = start_index_zero ? static_cast<int>(total_bits) - 1 : static_cast<int>(total_bits);

    for (int index : permutation_rule) {
        if (index < min_index || index > max_index) {
            return false;
        }
    }

    return true;
}

std::vector<int> BitPermutator::bytesToBits(const std::vector<uint8_t>& data, bool lsb_first) const {
    std::vector<int> bits;
    bits.reserve(data.size() * 8);

    for (uint8_t byte : data) {
        if (lsb_first) {
            for (int i = 0; i < 8; ++i) {
                bits.push_back((byte >> i) & 1);
            }
        } else {
            for (int i = 7; i >= 0; --i) {
                bits.push_back((byte >> i) & 1);
            }
        }
    }

    return bits;
}

std::vector<uint8_t> BitPermutator::bitsToBytes(const std::vector<int>& bits, bool lsb_first) const {
    if (bits.empty()) {
        return {};
    }

    size_t byte_count = (bits.size() + 7) / 8;
    std::vector<uint8_t> bytes(byte_count, 0);

    for (size_t i = 0; i < bits.size(); ++i) {
        if (bits[i]) {
            bytes[i / 8] |= (1 << (i % 8));
        }
    }

    return bytes;
}

std::vector<int> BitPermutator::adjustPermutationRule(const std::vector<int>& rule, bool start_index_zero) const {
    if (start_index_zero) {
        return rule;
    } else {
        std::vector<int> adjusted_rule;
        adjusted_rule.reserve(rule.size());
        
        for (int index : rule) {
            adjusted_rule.push_back(index - 1);
        }
        
        return adjusted_rule;
    }
}

std::vector<int> BitPermutator::applyPermutation(const std::vector<int>& bits, const std::vector<int>& rule) const {
    std::vector<int> permuted_bits;
    permuted_bits.reserve(rule.size());

    for (int source_position : rule) {
        if (source_position >= 0 && source_position < static_cast<int>(bits.size())) {
            permuted_bits.push_back(bits[source_position]);
        } else {
            permuted_bits.push_back(0);
        }
    }

    return permuted_bits;
}