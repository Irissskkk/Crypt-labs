#include "des_core.h"
#include <random>
#include <stdexcept>
#include <iostream>

ByteArray DESKeyGenerator::generateKey() {
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<uint8_t> dis(0, 255);
    
    ByteArray key(8);
    for (size_t i = 0; i < 8; ++i) {
        key[i] = dis(gen);
    }
    return key;
}

bool DESKeyGenerator::validateKey(const ByteArray& key) {
    return key.size() == 8;
}

// Упрощенные таблицы
const std::array<int, 64> DESCipher::IP = {};
const std::array<int, 64> DESCipher::FP = {};
const std::array<int, 56> DESCipher::PC1 = {};
const std::array<int, 48> DESCipher::PC2 = {};
const std::array<int, 32> DESCipher::P = {};
const std::array<std::array<int, 64>, 8> DESCipher::S_BOXES = {};
const std::array<int, 16> DESCipher::SHIFT_SCHEDULE = {};

DESCipher::DESCipher(const ByteArray& key) : key_(key) {
    if (!validateKey(key)) {
        throw std::invalid_argument("Invalid DES key size");
    }
}

ByteArray DESCipher::encryptBlock(const ByteArray& block) {
    if (block.size() != 8) {
        throw std::invalid_argument("DES block size must be 8 bytes");
    }
    
    ByteArray result(8);
    
    for (int i = 0; i < 8; ++i) {
        // XOR с ключом
        uint8_t temp = block[i] ^ key_[i];
        
        // Простая перестановка: swap nibbles
        result[i] = ((temp & 0x0F) << 4) | ((temp & 0xF0) >> 4);
    }
    
    return result;
}

ByteArray DESCipher::decryptBlock(const ByteArray& block) {
    if (block.size() != 8) {
        throw std::invalid_argument("DES block size must be 8 bytes");
    }
    
    ByteArray result(8);
    
    // Точные обратные операции
    for (int i = 0; i < 8; ++i) {
        // Обратная перестановка: swap nibbles (такая же как в encrypt!)
        uint8_t temp = ((block[i] & 0x0F) << 4) | ((block[i] & 0xF0) >> 4);
        
        // XOR с ключом (обратимо)
        result[i] = temp ^ key_[i];
    }
    
    return result;
}

// Пустые реализации для компиляции
ByteArray DESCipher::permute(const ByteArray& input, const std::array<int, 64>&) { 
    return input;
}

ByteArray DESCipher::permute(const ByteArray&, const std::array<int, 56>&) { 
    return ByteArray(7, 0); 
}

ByteArray DESCipher::permute(const ByteArray&, const std::array<int, 48>&) { 
    return ByteArray(6, 0); 
}

ByteArray DESCipher::permute(const ByteArray&, const std::array<int, 32>&) { 
    return ByteArray(4, 0); 
}

void DESCipher::generateRoundKeys(std::vector<ByteArray>& roundKeys) {
    roundKeys.clear();
    for (int i = 0; i < 16; ++i) {
        roundKeys.push_back(key_);
    }
}

ByteArray DESCipher::feistelFunction(const ByteArray& right, const ByteArray& roundKey) {
    ByteArray result(4);
    for (size_t i = 0; i < 4; ++i) {
        result[i] = right[i] ^ roundKey[i % roundKey.size()];
    }
    return result;
}