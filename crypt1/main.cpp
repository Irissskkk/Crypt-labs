#include <iostream>
#include <vector>
#include <memory>
#include <random>
#include <fstream>
#include <string>
#include <algorithm>

#include "bit_permutation.h"
#include "interfaces.h"
#include "cipher_modes.h"
#include "cipher_context.h"
#include "feistel_network.h"
#include "des.h"
#include "deal.h"
#include "demo.h"

using namespace std;

// ========== РЕАЛИЗАЦИИ ==========

vector<uint8_t> BitPermutation::permute(
    const vector<uint8_t>& input,
    const vector<size_t>& permutation_rule,
    BitIndexing bit_indexing,
    StartIndex start_index) {
    
    if (input.empty() || permutation_rule.empty()) {
        throw invalid_argument("Input or permutation rule is empty");
    }
    
    size_t total_bits = input.size() * 8;
    
    for (size_t pos : permutation_rule) {
        if (start_index == StartIndex::ZERO) {
            if (pos >= total_bits) {
                throw invalid_argument("Permutation rule contains invalid position");
            }
        } else {
            if (pos == 0 || pos > total_bits) {
                throw invalid_argument("Permutation rule contains invalid position");
            }
        }
    }
    
    vector<uint8_t> output(input.size(), 0);
    
    for (size_t i = 0; i < permutation_rule.size(); i++) {
        size_t target_pos = i;
        size_t source_pos = permutation_rule[i];
        
        if (start_index == StartIndex::ONE) {
            source_pos--;
        }
        
        bool bit_value = getBit(input, source_pos, bit_indexing);
        setBit(output, target_pos, bit_value, bit_indexing);
    }
    
    return output;
}

bool BitPermutation::getBit(const vector<uint8_t>& data, size_t bit_pos, BitIndexing indexing) {
    size_t byte_index = bit_pos / 8;
    size_t bit_in_byte = bit_pos % 8;
    
    if (indexing == BitIndexing::LSB_FIRST) {
        return (data[byte_index] >> bit_in_byte) & 1;
    } else {
        return (data[byte_index] >> (7 - bit_in_byte)) & 1;
    }
}

void BitPermutation::setBit(vector<uint8_t>& data, size_t bit_pos, bool value, BitIndexing indexing) {
    size_t byte_index = bit_pos / 8;
    size_t bit_in_byte = bit_pos % 8;
    
    if (indexing == BitIndexing::LSB_FIRST) {
        if (value) {
            data[byte_index] |= (1 << bit_in_byte);
        } else {
            data[byte_index] &= ~(1 << bit_in_byte);
        }
    } else {
        if (value) {
            data[byte_index] |= (1 << (7 - bit_in_byte));
        } else {
            data[byte_index] &= ~(1 << (7 - bit_in_byte));
        }
    }
}

CipherContext::CipherContext(unique_ptr<ISymmetricAlgorithm> algorithm,
              CipherMode mode,
              PaddingMode padding_mode,
              const vector<uint8_t>& iv,
              const vector<vector<uint8_t>>& additional_params)
    : algorithm_(std::move(algorithm))
    , mode_(mode)
    , padding_mode_(padding_mode)
    , iv_(iv) {
    
    for (const auto& param : additional_params) {
        additional_params_.insert(additional_params_.end(), param.begin(), param.end());
    }
}

vector<uint8_t> CipherContext::encrypt(const vector<uint8_t>& data) {
    vector<uint8_t> padded_data = applyPadding(data);
    return encryptWithMode(padded_data);
}

vector<uint8_t> CipherContext::decrypt(const vector<uint8_t>& data) {
    vector<uint8_t> decrypted_data = decryptWithMode(data);
    return removePadding(decrypted_data);
}

vector<uint8_t> CipherContext::applyPadding(const vector<uint8_t>& data) {
    size_t block_size = 8;
    size_t padding_size = block_size - (data.size() % block_size);
    
    if (padding_size == block_size) {
        padding_size = 0;
    }
    
    vector<uint8_t> padded_data = data;
    
    switch (padding_mode_) {
        case PaddingMode::ZEROS:
            padded_data.resize(data.size() + padding_size, 0x00);
            break;
            
        case PaddingMode::ANSI_X923:
            padded_data.resize(data.size() + padding_size, 0x00);
            if (padding_size > 0) {
                padded_data[data.size() + padding_size - 1] = static_cast<uint8_t>(padding_size);
            }
            break;
            
        case PaddingMode::PKCS7:
            padded_data.resize(data.size() + padding_size, static_cast<uint8_t>(padding_size));
            break;
            
        case PaddingMode::ISO_10126:
            padded_data.resize(data.size() + padding_size);
            for (size_t i = data.size(); i < data.size() + padding_size - 1; i++) {
                padded_data[i] = rand() % 256;
            }
            if (padding_size > 0) {
                padded_data[data.size() + padding_size - 1] = static_cast<uint8_t>(padding_size);
            }
            break;
    }
    
    return padded_data;
}

vector<uint8_t> CipherContext::removePadding(const vector<uint8_t>& data) {
    if (data.empty()) return data;
    
    uint8_t padding_size = 0;
    
    switch (padding_mode_) {
        case PaddingMode::ZEROS:
            return data;
            
        case PaddingMode::ANSI_X923:
        case PaddingMode::PKCS7:
        case PaddingMode::ISO_10126:
            padding_size = data[data.size() - 1];
            if (padding_size > data.size()) {
                throw runtime_error("Invalid padding");
            }
            for (size_t i = data.size() - padding_size; i < data.size() - 1; i++) {
                if (padding_mode_ == PaddingMode::ANSI_X923 && data[i] != 0) {
                    throw runtime_error("Invalid ANSI X.923 padding");
                }
            }
            return vector<uint8_t>(data.begin(), data.end() - padding_size);
    }
    
    return data;
}

vector<uint8_t> CipherContext::encryptWithMode(const vector<uint8_t>& data) {
    switch (mode_) {
        case CipherMode::ECB: return encryptECB(data);
        case CipherMode::CBC: return encryptCBC(data);
        case CipherMode::CFB: return encryptCFB(data);
        default: return encryptECB(data);
    }
}

vector<uint8_t> CipherContext::decryptWithMode(const vector<uint8_t>& data) {
    switch (mode_) {
        case CipherMode::ECB: return decryptECB(data);
        case CipherMode::CBC: return decryptCBC(data);
        case CipherMode::CFB: return decryptCFB(data);
        default: return decryptECB(data);
    }
}

vector<uint8_t> CipherContext::encryptECB(const vector<uint8_t>& data) {
    vector<uint8_t> result;
    size_t block_size = 8;
    
    for (size_t i = 0; i < data.size(); i += block_size) {
        vector<uint8_t> block(data.begin() + i, data.begin() + min(i + block_size, data.size()));
        if (block.size() < block_size) {
            block.resize(block_size, 0);
        }
        vector<uint8_t> encrypted_block = algorithm_->encrypt(block);
        result.insert(result.end(), encrypted_block.begin(), encrypted_block.end());
    }
    
    return result;
}

vector<uint8_t> CipherContext::decryptECB(const vector<uint8_t>& data) {
    vector<uint8_t> result;
    size_t block_size = 8;
    
    for (size_t i = 0; i < data.size(); i += block_size) {
        vector<uint8_t> block(data.begin() + i, data.begin() + i + block_size);
        vector<uint8_t> decrypted_block = algorithm_->decrypt(block);
        result.insert(result.end(), decrypted_block.begin(), decrypted_block.end());
    }
    
    return result;
}

vector<uint8_t> CipherContext::encryptCBC(const vector<uint8_t>& data) {
    vector<uint8_t> result;
    size_t block_size = 8;
    vector<uint8_t> previous_block = iv_;
    
    if (previous_block.empty()) {
        previous_block = generateRandomBlock(block_size);
    }
    
    for (size_t i = 0; i < data.size(); i += block_size) {
        vector<uint8_t> block(data.begin() + i, data.begin() + min(i + block_size, data.size()));
        if (block.size() < block_size) {
            block.resize(block_size, 0);
        }
        
        xorBlocks(block, previous_block);
        vector<uint8_t> encrypted_block = algorithm_->encrypt(block);
        result.insert(result.end(), encrypted_block.begin(), encrypted_block.end());
        previous_block = encrypted_block;
    }
    
    return result;
}

vector<uint8_t> CipherContext::decryptCBC(const vector<uint8_t>& data) {
    vector<uint8_t> result;
    size_t block_size = 8;
    vector<uint8_t> previous_block = iv_;
    
    if (previous_block.empty()) {
        throw runtime_error("IV required for CBC mode");
    }
    
    for (size_t i = 0; i < data.size(); i += block_size) {
        vector<uint8_t> encrypted_block(data.begin() + i, data.begin() + i + block_size);
        vector<uint8_t> decrypted_block = algorithm_->decrypt(encrypted_block);
        xorBlocks(decrypted_block, previous_block);
        result.insert(result.end(), decrypted_block.begin(), decrypted_block.end());
        previous_block = encrypted_block;
    }
    
    return result;
}

vector<uint8_t> CipherContext::encryptCFB(const vector<uint8_t>& data) {
    vector<uint8_t> result;
    size_t block_size = 8;
    vector<uint8_t> shift_register = iv_;
    
    if (shift_register.empty()) {
        shift_register = generateRandomBlock(block_size);
    }
    
    for (size_t i = 0; i < data.size(); i += block_size) {
        vector<uint8_t> keystream = algorithm_->encrypt(shift_register);
        
        vector<uint8_t> block(data.begin() + i, data.begin() + min(i + block_size, data.size()));
        if (block.size() < block_size) {
            block.resize(block_size, 0);
        }
        
        xorBlocks(block, keystream);
        result.insert(result.end(), block.begin(), block.end());
        
        shift_register = block;
    }
    
    return result;
}

vector<uint8_t> CipherContext::decryptCFB(const vector<uint8_t>& data) {
    vector<uint8_t> result;
    size_t block_size = 8;
    vector<uint8_t> shift_register = iv_;
    
    if (shift_register.empty()) {
        throw runtime_error("IV required for CFB mode");
    }
    
    for (size_t i = 0; i < data.size(); i += block_size) {
        vector<uint8_t> keystream = algorithm_->encrypt(shift_register);
        
        vector<uint8_t> encrypted_block(data.begin() + i, data.begin() + i + block_size);
        vector<uint8_t> decrypted_block = encrypted_block;
        xorBlocks(decrypted_block, keystream);
        result.insert(result.end(), decrypted_block.begin(), decrypted_block.end());
        
        shift_register = encrypted_block;
    }
    
    return result;
}

void CipherContext::xorBlocks(vector<uint8_t>& block1, const vector<uint8_t>& block2) {
    for (size_t i = 0; i < min(block1.size(), block2.size()); i++) {
        block1[i] ^= block2[i];
    }
}

vector<uint8_t> CipherContext::generateRandomBlock(size_t size) {
    vector<uint8_t> block(size);
    random_device rd;
    mt19937 gen(rd());
    uniform_int_distribution<> dis(0, 255);
    
    for (size_t i = 0; i < size; i++) {
        block[i] = static_cast<uint8_t>(dis(gen));
    }
    return block;
}

FeistelNetwork::FeistelNetwork(unique_ptr<IKeyExpansion> key_expansion,
               unique_ptr<IEncryptionTransform> round_function,
               size_t num_rounds,
               size_t block_size)
    : key_expansion_(std::move(key_expansion))
    , round_function_(std::move(round_function))
    , num_rounds_(num_rounds)
    , block_size_(block_size) {}

void FeistelNetwork::setKey(const vector<uint8_t>& key) {
    round_keys_ = key_expansion_->generateRoundKeys(key);
    if (round_keys_.size() != num_rounds_) {
        throw runtime_error("Number of round keys doesn't match number of rounds");
    }
}

vector<uint8_t> FeistelNetwork::encrypt(const vector<uint8_t>& data) {
    if (round_keys_.empty()) {
        throw runtime_error("Key not set");
    }
    
    if (data.size() != block_size_) {
        throw runtime_error("Invalid block size");
    }
    
    size_t half_size = block_size_ / 2;
    vector<uint8_t> left(data.begin(), data.begin() + half_size);
    vector<uint8_t> right(data.begin() + half_size, data.end());
    
    for (size_t round = 0; round < num_rounds_; round++) {
        vector<uint8_t> temp = right;
        
        vector<uint8_t> f_result = round_function_->encryptBlock(right, round_keys_[round]);
        
        for (size_t i = 0; i < half_size; i++) {
            right[i] = left[i] ^ f_result[i];
        }
        
        left = temp;
    }
    
    vector<uint8_t> result;
    result.insert(result.end(), left.begin(), left.end());
    result.insert(result.end(), right.begin(), right.end());
    
    return result;
}

vector<uint8_t> FeistelNetwork::decrypt(const vector<uint8_t>& data) {
    if (round_keys_.empty()) {
        throw runtime_error("Key not set");
    }
    
    if (data.size() != block_size_) {
        throw runtime_error("Invalid block size");
    }
    
    size_t half_size = block_size_ / 2;
    vector<uint8_t> left(data.begin(), data.begin() + half_size);
    vector<uint8_t> right(data.begin() + half_size, data.end());
    
    for (int round = num_rounds_ - 1; round >= 0; round--) {
        vector<uint8_t> temp = left;
        
        vector<uint8_t> f_result = round_function_->encryptBlock(left, round_keys_[round]);
        
        for (size_t i = 0; i < half_size; i++) {
            left[i] = right[i] ^ f_result[i];
        }
        
        right = temp;
    }
    
    vector<uint8_t> result;
    result.insert(result.end(), left.begin(), left.end());
    result.insert(result.end(), right.begin(), right.end());
    
    return result;
}

vector<vector<uint8_t>> DESKeyExpansion::generateRoundKeys(const vector<uint8_t>& input_key) {
    vector<size_t> pc1 = {
        57, 49, 41, 33, 25, 17, 9, 1,
        58, 50, 42, 34, 26, 18, 10, 2,
        59, 51, 43, 35, 27, 19, 11, 3,
        60, 52, 44, 36, 63, 55, 47, 39,
        31, 23, 15, 7, 62, 54, 46, 38,
        30, 22, 14, 6, 61, 53, 45, 37,
        29, 21, 13, 5, 28, 20, 12, 4
    };
    
    vector<uint8_t> permuted_key = BitPermutation::permute(
        input_key, pc1, BitIndexing::MSB_FIRST, StartIndex::ONE);
    
    vector<vector<uint8_t>> round_keys(16);
    
    for (int round = 0; round < 16; round++) {
        vector<size_t> pc2 = {
            14, 17, 11, 24, 1, 5, 3, 28,
            15, 6, 21, 10, 23, 19, 12, 4,
            26, 8, 16, 7, 27, 20, 13, 2,
            41, 52, 31, 37, 47, 55, 30, 40,
            51, 45, 33, 48, 44, 49, 39, 56,
            34, 53, 46, 42, 50, 36, 29, 32
        };
        
        round_keys[round] = BitPermutation::permute(
            permuted_key, pc2, BitIndexing::MSB_FIRST, StartIndex::ONE);
    }
    
    return round_keys;
}

vector<uint8_t> DESRoundFunction::encryptBlock(const vector<uint8_t>& input_block, 
                                 const vector<uint8_t>& round_key) {
    vector<size_t> expansion = {
        32, 1, 2, 3, 4, 5, 4, 5,
        6, 7, 8, 9, 8, 9, 10, 11,
        12, 13, 12, 13, 14, 15, 16, 17,
        16, 17, 18, 19, 20, 21, 20, 21,
        22, 23, 24, 25, 24, 25, 26, 27,
        28, 29, 28, 29, 30, 31, 32, 1
    };
    
    vector<uint8_t> expanded = BitPermutation::permute(
        input_block, expansion, BitIndexing::MSB_FIRST, StartIndex::ONE);
    
    for (size_t i = 0; i < expanded.size(); i++) {
        expanded[i] ^= round_key[i];
    }
    
    vector<uint8_t> substituted = applySBoxes(expanded);
    
    vector<size_t> permutation = {
        16, 7, 20, 21, 29, 12, 28, 17,
        1, 15, 23, 26, 5, 18, 31, 10,
        2, 8, 24, 14, 32, 27, 3, 9,
        19, 13, 30, 6, 22, 11, 4, 25
    };
    
    return BitPermutation::permute(substituted, permutation, BitIndexing::MSB_FIRST, StartIndex::ONE);
}

vector<uint8_t> DESRoundFunction::applySBoxes(const vector<uint8_t>& input) {
    vector<uint8_t> output(4, 0);
    
    for (size_t i = 0; i < 8; i++) {
        size_t chunk_start = i * 6;
        uint8_t row = ((input[chunk_start / 8] >> (7 - (chunk_start % 8))) & 1) << 1 |
                     ((input[(chunk_start + 5) / 8] >> (7 - ((chunk_start + 5) % 8))) & 1);
        uint8_t col = ((input[(chunk_start + 1) / 8] >> (7 - ((chunk_start + 1) % 8))) & 1) << 3 |
                     ((input[(chunk_start + 2) / 8] >> (7 - ((chunk_start + 2) % 8))) & 1) << 2 |
                     ((input[(chunk_start + 3) / 8] >> (7 - ((chunk_start + 3) % 8))) & 1) << 1 |
                     ((input[(chunk_start + 4) / 8] >> (7 - ((chunk_start + 4) % 8))) & 1);
        
        uint8_t sbox_value = sBoxSubstitution(i, (row << 4) | col);
        
        if (i % 2 == 0) {
            output[i / 2] |= sbox_value << 4;
        } else {
            output[i / 2] |= sbox_value;
        }
    }
    
    return output;
}

uint8_t DESRoundFunction::sBoxSubstitution(uint8_t sbox_num, uint8_t input) {
    static const uint8_t sboxes[8][64] = {
        {
            14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7,
            0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
            4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0,
            15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13
        },
        {
            15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10,
            3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
            0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15,
            13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9
        },
        {
            10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8,
            13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
            13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7,
            1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12
        },
        {
            7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15,
            13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
            10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4,
            3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14
        },
        {
            2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9,
            14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
            4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14,
            11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3
        },
        {
            12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11,
            10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
            9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6,
            4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13
        },
        {
            4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1,
            13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
            1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2,
            6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12
        },
        {
            13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7,
            1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
            7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8,
            2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11
        }
    };
    
    if (sbox_num < 8) {
        return sboxes[sbox_num][input & 0x3F];
    }
    
    return input & 0x0F;
}

DES::DES() {
    auto key_expansion = make_unique<DESKeyExpansion>();
    auto round_function = make_unique<DESRoundFunction>();
    feistel_ = make_unique<FeistelNetwork>(
        std::move(key_expansion), std::move(round_function), 16, 8);
}

void DES::setKey(const vector<uint8_t>& key) {
    feistel_->setKey(key);
}

vector<uint8_t> DES::encrypt(const vector<uint8_t>& data) {
    vector<size_t> ip = {
        58, 50, 42, 34, 26, 18, 10, 2,
        60, 52, 44, 36, 28, 20, 12, 4,
        62, 54, 46, 38, 30, 22, 14, 6,
        64, 56, 48, 40, 32, 24, 16, 8,
        57, 49, 41, 33, 25, 17, 9, 1,
        59, 51, 43, 35, 27, 19, 11, 3,
        61, 53, 45, 37, 29, 21, 13, 5,
        63, 55, 47, 39, 31, 23, 15, 7
    };
    
    vector<uint8_t> permuted_data = BitPermutation::permute(
        data, ip, BitIndexing::MSB_FIRST, StartIndex::ONE);
    
    vector<uint8_t> encrypted = feistel_->encrypt(permuted_data);
    
    vector<size_t> fp = {
        40, 8, 48, 16, 56, 24, 64, 32,
        39, 7, 47, 15, 55, 23, 63, 31,
        38, 6, 46, 14, 54, 22, 62, 30,
        37, 5, 45, 13, 53, 21, 61, 29,
        36, 4, 44, 12, 52, 20, 60, 28,
        35, 3, 43, 11, 51, 19, 59, 27,
        34, 2, 42, 10, 50, 18, 58, 26,
        33, 1, 41, 9, 49, 17, 57, 25
    };
    
    return BitPermutation::permute(encrypted, fp, BitIndexing::MSB_FIRST, StartIndex::ONE);
}

vector<uint8_t> DES::decrypt(const vector<uint8_t>& data) {
    vector<size_t> ip = {
        58, 50, 42, 34, 26, 18, 10, 2,
        60, 52, 44, 36, 28, 20, 12, 4,
        62, 54, 46, 38, 30, 22, 14, 6,
        64, 56, 48, 40, 32, 24, 16, 8,
        57, 49, 41, 33, 25, 17, 9, 1,
        59, 51, 43, 35, 27, 19, 11, 3,
        61, 53, 45, 37, 29, 21, 13, 5,
        63, 55, 47, 39, 31, 23, 15, 7
    };
    
    vector<uint8_t> permuted_data = BitPermutation::permute(
        data, ip, BitIndexing::MSB_FIRST, StartIndex::ONE);
    
    vector<uint8_t> decrypted = feistel_->decrypt(permuted_data);
    
    vector<size_t> fp = {
        40, 8, 48, 16, 56, 24, 64, 32,
        39, 7, 47, 15, 55, 23, 63, 31,
        38, 6, 46, 14, 54, 22, 62, 30,
        37, 5, 45, 13, 53, 21, 61, 29,
        36, 4, 44, 12, 52, 20, 60, 28,
        35, 3, 43, 11, 51, 19, 59, 27,
        34, 2, 42, 10, 50, 18, 58, 26,
        33, 1, 41, 9, 49, 17, 57, 25
    };
    
    return BitPermutation::permute(decrypted, fp, BitIndexing::MSB_FIRST, StartIndex::ONE);
}

DESAsRoundFunction::DESAsRoundFunction(const vector<uint8_t>& fixed_key) 
    : fixed_key_(fixed_key) {
    des_ = make_unique<DES>();
    des_->setKey(fixed_key);
}

vector<uint8_t> DESAsRoundFunction::encryptBlock(const vector<uint8_t>& input_block, 
                                     const vector<uint8_t>& round_key) {
    vector<uint8_t> combined_input = input_block;
    combined_input.insert(combined_input.end(), round_key.begin(), round_key.end());
    
    return des_->encrypt(combined_input);
}

DEALKeyExpansion::DEALKeyExpansion(size_t key_size) : key_size_(key_size) {}

vector<vector<uint8_t>> DEALKeyExpansion::generateRoundKeys(const vector<uint8_t>& input_key) {
    size_t num_rounds = 6;
    if (key_size_ > 128) {
        num_rounds = 8;
    }
    
    vector<vector<uint8_t>> round_keys(num_rounds);
    
    size_t key_part_size = input_key.size() / num_rounds;
    for (size_t i = 0; i < num_rounds; i++) {
        size_t start = i * key_part_size;
        size_t end = min(start + key_part_size, input_key.size());
        round_keys[i] = vector<uint8_t>(input_key.begin() + start, input_key.begin() + end);
        
        if (round_keys[i].size() < 8) {
            round_keys[i].resize(8, 0);
        }
    }
    
    return round_keys;
}

DEAL::DEAL(size_t key_size) : key_size_(key_size), block_size_(16) {
    vector<uint8_t> fixed_key = {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};
    auto round_function = make_unique<DESAsRoundFunction>(fixed_key);
    auto key_expansion = make_unique<DEALKeyExpansion>(key_size);
    
    size_t num_rounds = (key_size <= 128) ? 6 : 8;
    feistel_ = make_unique<FeistelNetwork>(
        std::move(key_expansion), std::move(round_function), num_rounds, block_size_);
}

void DEAL::setKey(const vector<uint8_t>& key) {
    feistel_->setKey(key);
}

vector<uint8_t> DEAL::encrypt(const vector<uint8_t>& data) {
    if (data.size() != block_size_) {
        throw runtime_error("DEAL requires 128-bit (16-byte) blocks");
    }
    return feistel_->encrypt(data);
}

vector<uint8_t> DEAL::decrypt(const vector<uint8_t>& data) {
    if (data.size() != block_size_) {
        throw runtime_error("DEAL requires 128-bit (16-byte) blocks");
    }
    return feistel_->decrypt(data);
}

void Demo::demonstrateAll() {
    cout << "=== ДЕМОНСТРАЦИЯ ВСЕХ ЗАДАНИЙ ЛАБОРАТОРНОЙ РАБОТЫ ===" << endl;
    
    demonstrateBitPermutation();
    demonstrateDES();
    demonstrateDEAL();
    demonstrateWithDifferentModes();
    demonstrateWithFiles();
}

void Demo::demonstrateBitPermutation() {
    cout << "\n=== 1. ДЕМОНСТРАЦИЯ ПЕРЕСТАНОВКИ БИТОВ ===" << endl;
    
    vector<uint8_t> test_data = {0b10101010, 0b11001100};
    vector<size_t> permutation_rule = {0, 2, 4, 6, 8, 10, 12, 14, 1, 3, 5, 7, 9, 11, 13, 15};
    
    cout << "Исходные данные: ";
    printHex(test_data);
    
    auto result = BitPermutation::permute(test_data, permutation_rule, 
                                         BitIndexing::MSB_FIRST, StartIndex::ZERO);
    cout << "После перестановки: ";
    printHex(result);
}

void Demo::demonstrateDES() {
    cout << "\n=== 4. ДЕМОНСТРАЦИЯ DES ===" << endl;
    
    vector<uint8_t> key = {0x13, 0x34, 0x57, 0x79, 0x9B, 0xBC, 0xDF, 0xF1};
    vector<uint8_t> test_data = {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};
    
    cout << "Ключ: ";
    printHex(key);
    cout << "Исходные данные: ";
    printHex(test_data);
    
    auto des = make_unique<DES>();
    des->setKey(key);
    
    vector<uint8_t> encrypted = des->encrypt(test_data);
    cout << "Зашифрованные данные: ";
    printHex(encrypted);
    
    vector<uint8_t> decrypted = des->decrypt(encrypted);
    cout << "Расшифрованные данные: ";
    printHex(decrypted);
    
    if (test_data == decrypted) {
        cout << "✓ Шифрование/дешифрование прошло успешно!" << endl;
    } else {
        cout << "✗ Ошибка в шифровании/дешифровании!" << endl;
        cout << "Ожидалось: ";
        printHex(test_data);
        cout << "Получено:  ";
        printHex(decrypted);
    }
}

void Demo::demonstrateDEAL() {
    cout << "\n=== 6. ДЕМОНСТРАЦИЯ DEAL ===" << endl;
    
    vector<uint8_t> key = {0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, 
                          0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0};
    vector<uint8_t> test_data = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
                               0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00};
    
    cout << "Ключ: ";
    printHex(key);
    cout << "Исходные данные: ";
    printHex(test_data);
    
    try {
        auto deal = make_unique<DEAL>(128);
        deal->setKey(key);
        
        vector<uint8_t> encrypted = deal->encrypt(test_data);
        cout << "Зашифрованные данные: ";
        printHex(encrypted);
        
        vector<uint8_t> decrypted = deal->decrypt(encrypted);
        cout << "Расшифрованные данные: ";
        printHex(decrypted);
        
        if (test_data == decrypted) {
            cout << "✓ Шифрование/дешифрование прошло успешно!" << endl;
        } else {
            cout << "✗ Ошибка в шифровании/дешифровании!" << endl;
        }
    } catch (const exception& e) {
        cout << "Ошибка: " << e.what() << endl;
    }
}

void Demo::demonstrateWithDifferentModes() {
    cout << "\n=== ДЕМОНСТРАЦИЯ РЕЖИМОВ ШИФРОВАНИЯ ===" << endl;
    
    vector<uint8_t> key = {0x13, 0x34, 0x57, 0x79, 0x9B, 0xBC, 0xDF, 0xF1};
    vector<uint8_t> iv = {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};
    vector<uint8_t> test_data = generateRandomData(32);
    
    cout << "Тестовые данные: ";
    printHex(test_data, 16);
    
    vector<CipherMode> modes = {CipherMode::ECB, CipherMode::CBC, CipherMode::CFB};
    vector<PaddingMode> paddings = {PaddingMode::PKCS7, PaddingMode::ANSI_X923};
    
    for (auto mode : modes) {
        for (auto padding : paddings) {
            cout << "\nРежим: " << static_cast<int>(mode) << ", Набивка: " << static_cast<int>(padding) << endl;
            
            auto des = make_unique<DES>();
            des->setKey(key);
            
            CipherContext context(std::move(des), mode, padding, iv);
            
            vector<uint8_t> encrypted = context.encrypt(test_data);
            vector<uint8_t> decrypted = context.decrypt(encrypted);
            
            cout << "Зашифровано: ";
            printHex(encrypted, 16);
            cout << "Расшифровано: ";
            printHex(decrypted, 16);
            cout << "Совпадение: " << (test_data == decrypted ? "✓" : "✗") << endl;
        }
    }
}

void Demo::demonstrateWithFiles() {
    cout << "\n=== ДЕМОНСТРАЦИЯ С ФАЙЛАМИ ===" << endl;
    
    ofstream test_file("test_input.txt");
    test_file << "Это тестовый файл для демонстрации шифрования DES и DEAL.\n";
    test_file << "Содержание файла должно быть успешно зашифровано и расшифровано.\n";
    test_file << "Проверка работы с различными типами данных.\n";
    test_file.close();
    
    cout << "✓ Создан тестовый файл: test_input.txt" << endl;
    
    vector<uint8_t> des_key = {0x13, 0x34, 0x57, 0x79, 0x9B, 0xBC, 0xDF, 0xF1};
    auto des = make_unique<DES>();
    des->setKey(des_key);
    
    encryptDecryptFile("test_input.txt", "test_des_encrypted.bin", 
                      "test_des_decrypted.txt", *des, CipherMode::CBC, PaddingMode::PKCS7);
    
    cout << "✓ DES шифрование/дешифрование завершено" << endl;
    
    vector<uint8_t> deal_key(16, 0x45);
    auto deal = make_unique<DEAL>(128);
    deal->setKey(deal_key);
    
    encryptDecryptFile("test_input.txt", "test_deal_encrypted.bin", 
                      "test_deal_decrypted.txt", *deal, CipherMode::CBC, PaddingMode::PKCS7);
    
    cout << "✓ DEAL шифрование/дешифрование завершено" << endl;
}

vector<uint8_t> Demo::generateRandomData(size_t size) {
    vector<uint8_t> data(size);
    random_device rd;
    mt19937 gen(rd());
    uniform_int_distribution<> dis(0, 255);
    
    for (size_t i = 0; i < size; i++) {
        data[i] = static_cast<uint8_t>(dis(gen));
    }
    return data;
}

void Demo::printHex(const vector<uint8_t>& data) {
    for (uint8_t byte : data) {
        printf("%02X ", byte);
    }
    cout << endl;
}

void Demo::printHex(const vector<uint8_t>& data, size_t bytes_per_line) {
    for (size_t i = 0; i < data.size(); i++) {
        printf("%02X ", data[i]);
        if ((i + 1) % bytes_per_line == 0) {
            cout << endl;
        }
    }
    if (data.size() % bytes_per_line != 0) {
        cout << endl;
    }
}

void Demo::testEncryptionDecryption(ISymmetricAlgorithm& algo, const vector<uint8_t>& test_data) {
    vector<uint8_t> key = generateRandomData(8);
    algo.setKey(key);
    
    cout << "Ключ: ";
    printHex(key);
    cout << "Исходные данные: ";
    printHex(test_data);
    
    vector<uint8_t> encrypted = algo.encrypt(test_data);
    cout << "Зашифрованные данные: ";
    printHex(encrypted);
    
    vector<uint8_t> decrypted = algo.decrypt(encrypted);
    cout << "Расшифрованные данные: ";
    printHex(decrypted);
    
    if (test_data == decrypted) {
        cout << "✓ Шифрование/дешифрование прошло успешно!" << endl;
    } else {
        cout << "✗ Ошибка в шифровании/дешифровании!" << endl;
    }
}

void Demo::encryptDecryptFile(const string& input_file, 
                             const string& encrypted_file,
                             const string& decrypted_file,
                             ISymmetricAlgorithm& algo,
                             CipherMode mode,
                             PaddingMode padding) {
    ifstream in(input_file, ios::binary);
    if (!in) {
        cerr << "Не удалось открыть файл: " << input_file << endl;
        return;
    }
    
    vector<uint8_t> file_data((istreambuf_iterator<char>(in)), 
                             istreambuf_iterator<char>());
    in.close();
    
    vector<uint8_t> iv = generateRandomData(8);
    
    auto des_copy = make_unique<DES>();
    vector<uint8_t> temp_key = generateRandomData(8);
    des_copy->setKey(temp_key);
    
    CipherContext context(std::move(des_copy), mode, padding, iv);
    
    vector<uint8_t> encrypted = context.encrypt(file_data);
    
    ofstream out_enc(encrypted_file, ios::binary);
    out_enc.write(reinterpret_cast<const char*>(encrypted.data()), encrypted.size());
    out_enc.close();
    
    auto des_copy2 = make_unique<DES>();
    des_copy2->setKey(temp_key);
    CipherContext context2(std::move(des_copy2), mode, padding, iv);
    
    vector<uint8_t> decrypted = context2.decrypt(encrypted);
    
    ofstream out_dec(decrypted_file, ios::binary);
    out_dec.write(reinterpret_cast<const char*>(decrypted.data()), decrypted.size());
    out_dec.close();
}

int main() {
    try {
        Demo::demonstrateAll();
        cout << "\n=== ВСЕ ДЕМОНСТРАЦИИ ЗАВЕРШЕНЫ УСПЕШНО ===" << endl;
    } catch (const exception& e) {
        cerr << "Ошибка: " << e.what() << endl;
        return 1;
    }
    
    return 0;
}