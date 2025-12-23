#include "lab1task3.h"

// Реализация SimpleFeistelFunction
ByteArray SimpleFeistelFunction::apply(const ByteArray& halfBlock, const ByteArray& roundKey) {
    ByteArray result(halfBlock.size());
    
    // Простая F-функция: XOR с ключом и битовые операции
    for (size_t i = 0; i < halfBlock.size(); ++i) {
        uint8_t temp = halfBlock[i] ^ roundKey[i % roundKey.size()];
        
        temp = ((temp & 0x0F) << 4) | ((temp & 0xF0) >> 4); 
        temp = (temp << 1) | (temp >> 7); 
        
        result[i] = temp;
    }
    
    return result;
}

// Реализация SimpleFeistelKeySchedule
RoundKeys SimpleFeistelKeySchedule::generateKeys(const ByteArray& mainKey, size_t numRounds) {
    RoundKeys roundKeys;
    
    for (size_t round = 0; round < numRounds; ++round) {
        ByteArray roundKey(mainKey.size());
        
        for (size_t i = 0; i < mainKey.size(); ++i) {
            roundKey[i] = mainKey[i] ^ (round * 0x11);
            roundKey[i] = (roundKey[i] << 3) | (roundKey[i] >> 5); // Rotate left 3
        }
        
        roundKeys.push_back(roundKey);
    }
    
    return roundKeys;
}

// Реализация AdvancedFeistelFunction
ByteArray AdvancedFeistelFunction::apply(const ByteArray& halfBlock, const ByteArray& roundKey) {
    ByteArray result(halfBlock.size());
    
    for (size_t i = 0; i < halfBlock.size(); ++i) {
        uint8_t temp = halfBlock[i];
        
        temp ^= roundKey[i % roundKey.size()];
        
        temp = sbox[temp];
        
        result[i] = temp;
    }
    
    return result;
}

// Реализация AdvancedFeistelKeySchedule
RoundKeys AdvancedFeistelKeySchedule::generateKeys(const ByteArray& mainKey, size_t numRounds) {
    RoundKeys roundKeys;
    
    for (size_t round = 0; round < numRounds; ++round) {
        ByteArray roundKey(mainKey.size());
        
        for (size_t i = 0; i < mainKey.size(); ++i) {
            roundKey[i] = mainKey[(i + round) % mainKey.size()];
            roundKey[i] ^= (round * 0x37 + i * 0x17);
        }
        
        roundKeys.push_back(roundKey);
    }
    
    return roundKeys;
}

FeistelNetwork::FeistelNetwork(std::unique_ptr<IFeistelFunction> feistelFunction, std::unique_ptr<IFeistelKeySchedule> keySchedule, size_t numRounds, size_t blockSize) : feistelFunction_(std::move(feistelFunction)), keySchedule_(std::move(keySchedule)), numRounds_(numRounds), blockSize_(blockSize) {
    if (blockSize_ % 2 != 0 || blockSize_ < 4) {
        throw std::runtime_error("Block size must be even and at least 4 bytes");
    }
    if (numRounds_ < 4) {
        throw std::runtime_error("Number of rounds must be at least 4");
    }
}

std::pair<ByteArray, ByteArray> FeistelNetwork::splitBlock(const ByteArray& block) const {
    if (block.size() != blockSize_) {
        throw std::runtime_error("Block size mismatch. Expected: " + std::to_string(blockSize_) + ", got: " + std::to_string(block.size()));
    }
    
    size_t halfSize = blockSize_ / 2;
    ByteArray left(block.begin(), block.begin() + halfSize);
    ByteArray right(block.begin() + halfSize, block.end());
    
    return {left, right};
}

ByteArray FeistelNetwork::joinBlocks(const ByteArray& left, const ByteArray& right) const {
    ByteArray result;
    result.reserve(left.size() + right.size());
    result.insert(result.end(), left.begin(), left.end());
    result.insert(result.end(), right.begin(), right.end());
    return result;
}

ByteArray FeistelNetwork::encryptBlockFeistel(const ByteArray& block, const RoundKeys& roundKeys) {
    auto [left, right] = splitBlock(block);
    
    // Основной цикл Фейстеля
    size_t round = 0;
    for (round; round < numRounds_; ++round) {
        ByteArray temp = right;
        
        // Применяем F-функцию: F(right, roundKey)
        ByteArray feistelOutput = feistelFunction_->apply(right, roundKeys[round]);
        
        right.resize(left.size());
        size_t i = 0;
        for (i; i < left.size(); ++i) {
            right[i] = left[i] ^ feistelOutput[i];
        }
        
        // Новый left = старый right
        left = temp;
        
    }
    
    return joinBlocks(left, right);
}

ByteArray FeistelNetwork::decryptBlockFeistel(const ByteArray& block, const RoundKeys& roundKeys) {
    auto [left, right] = splitBlock(block);
    
    // Дешифрование - обратный порядок ключей
    for (size_t round = numRounds_; round > 0; --round) {
        ByteArray temp = left;
        
        ByteArray feistelOutput = feistelFunction_->apply(left, roundKeys[round - 1]);
        
        left.resize(right.size());
        size_t i = 0;
        for (i; i < right.size(); ++i) {
            left[i] = right[i] ^ feistelOutput[i];
        }
        
        right = temp;
        
    }
    
    return joinBlocks(left, right);
}

ByteArray FeistelNetwork::encrypt(const ByteArray& block, const ByteArray& mainKey) {
    if (block.size() != blockSize_) {
        throw std::runtime_error("Block size must be " + std::to_string(blockSize_) + " bytes");
    }
    RoundKeys roundKeys = keySchedule_->generateKeys(mainKey, numRounds_);
    
    return encryptBlockFeistel(block, roundKeys);
}

ByteArray FeistelNetwork::decrypt(const ByteArray& block, const ByteArray& mainKey) {
    if (block.size() != blockSize_) {
        throw std::runtime_error("Block size must be " + std::to_string(blockSize_) + " bytes");
    }
    
    RoundKeys roundKeys = keySchedule_->generateKeys(mainKey, numRounds_);
    
    return decryptBlockFeistel(block, roundKeys);
}

size_t FeistelNetwork::blockSize() const {
    return blockSize_;
}

void printHex(const std::string& label, const ByteArray& data) {
    std::cout << label << ": ";
    for (uint8_t byte : data) {
        std::cout << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(byte) << " ";
    }
    std::cout << std::dec << std::endl;
}

void printBinary(const std::string& label, const ByteArray& data) {
    std::cout << label << ":\n";
    for (uint8_t byte : data) {
        for (int i = 7; i >= 0; --i) {
            std::cout << ((byte >> i) & 1);
        }
        std::cout << " ";
    }
    std::cout << std::endl;
}

ByteArray stringToBytes(const std::string& str) {
    return ByteArray(str.begin(), str.end());
}

std::string bytesToString(const ByteArray& bytes) {
    return std::string(bytes.begin(), bytes.end());
}
