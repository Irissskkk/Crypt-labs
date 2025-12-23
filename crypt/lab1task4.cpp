#include "lab1task4.h"
#include <chrono>

// Реализация DESFeistelFunction

uint64_t DESFeistelFunction::bytesToUint64(const ByteArray& bytes) {
    uint64_t result = 0;
    for (size_t i = 0; i < 8 && i < bytes.size(); ++i) {
        result = (result << 8) | bytes[i];
    }
    return result;
}

ByteArray DESFeistelFunction::uint64ToBytes(uint64_t value) {
    ByteArray result(8);
    for (int i = 7; i >= 0; --i) {
        result[i] = value & 0xFF;
        value >>= 8;
    }
    return result;
}

uint64_t DESFeistelFunction::permute(uint64_t data, const int* permutation, int n) {
    uint64_t result = 0;
    for (int i = 0; i < n; ++i) {
        int bit_pos = permutation[i] - 1;
        if (data & (1ULL << (63 - bit_pos))) {
            result |= (1ULL << (n - 1 - i));
        }
    }
    return result;
}

uint32_t DESFeistelFunction::fFunction(uint32_t right, uint64_t roundKey) {
    // помещает 32-битные данные в старшую половину 64-битного числа для работы permute
    uint64_t expanded = permute(static_cast<uint64_t>(right) << 32, E, 48);
    
    expanded ^= roundKey;
    
    // Применение S-блоков
    uint32_t output = 0;
    for (int i = 0; i < 8; ++i) {
        int block = (expanded >> (42 - i * 6)) & 0x3F;
        int row = ((block & 0x20) >> 4) | (block & 0x01);
        int col = (block >> 1) & 0x0F;
        output = (output << 4) | S_BOX[i][row][col];
    }
    
    // Перестановка P
    output = static_cast<uint32_t>(permute(static_cast<uint64_t>(output) << 32, P, 32));
    
    return output;
}

ByteArray DESFeistelFunction::apply(const ByteArray& halfBlock, const ByteArray& roundKey) {
    if (halfBlock.size() != 4 || roundKey.size() != 6) {
        throw std::runtime_error("DES F-function requires 4-byte half-block and 6-byte round key");
    }
    
    uint32_t right = 0;
    for (size_t i = 0; i < 4; ++i) {
        right = (right << 8) | halfBlock[i];
    }
    
    uint64_t key = 0;
    for (size_t i = 0; i < 6; ++i) {
        key = (key << 8) | roundKey[i];
    }
    
    uint32_t result = fFunction(right, key);
    
    ByteArray output(4);
    for (int i = 3; i >= 0; --i) {
        output[i] = result & 0xFF;
        result >>= 8;
    }
    
    return output;
}

// Реализация DESKeySchedule

uint64_t DESKeySchedule::permute(uint64_t data, const int* permutation, int n) {
    uint64_t result = 0;
    for (int i = 0; i < n; ++i) {
        int bit_pos = permutation[i] - 1;
        if (data & (1ULL << (63 - bit_pos))) {
            result |= (1ULL << (n - 1 - i));
        }
    }
    return result;
}

uint64_t DESKeySchedule::leftShift(uint64_t key, int shift) {
    uint64_t left = (key >> 28) & 0x0FFFFFFF;
    uint64_t right = key & 0x0FFFFFFF;
    
    left = ((left << shift) | (left >> (28 - shift))) & 0x0FFFFFFF;
    right = ((right << shift) | (right >> (28 - shift))) & 0x0FFFFFFF;
    
    return (left << 28) | right;
}

RoundKeys DESKeySchedule::generateKeys(const ByteArray& mainKey, size_t numRounds) {
    if (mainKey.size() != 8) {
        throw std::runtime_error("DES requires 8-byte key");
    }
    
    uint64_t key = 0;
    for (size_t i = 0; i < 8; ++i) {
        key = (key << 8) | mainKey[i];
    }
    
    // Начальная перестановка PC1
    uint64_t permutedKey = permute(key, PC1, 56);
    
    RoundKeys roundKeys;
    uint64_t currentKey = permutedKey;
    
    for (size_t round = 0; round < numRounds; ++round) {

        currentKey = leftShift(currentKey, SHIFT_SCHEDULE[round]);
        
        // Перестановка PC2 для получения раундового ключа
        uint64_t roundKey = permute(currentKey, PC2, 48);
        
        // Преобразуем в ByteArray (6 байт)
        ByteArray keyBytes(6);
        for (int i = 5; i >= 0; --i) {
            keyBytes[i] = roundKey & 0xFF;
            roundKey >>= 8;
        }
        
        roundKeys.push_back(keyBytes);
    }
    
    return roundKeys;
}

// Реализация FeistelNetwork 

FeistelNetwork::FeistelNetwork(std::unique_ptr<IFeistelFunction> feistelFunction, std::unique_ptr<IFeistelKeySchedule> keySchedule, const ByteArray& mainKey, size_t numRounds, size_t blockSize) 
    : feistelFunction_(std::move(feistelFunction)), keySchedule_(std::move(keySchedule)), numRounds_(numRounds), blockSize_(blockSize), mainKey_(mainKey) {
    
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
    
    for (size_t round = 0; round < numRounds_; ++round) {
        ByteArray temp = right;
        
        // Применяем F-функцию: F(right, roundKey)
        ByteArray feistelOutput = feistelFunction_->apply(right, roundKeys[round]);
        
        right.resize(left.size());
        for (size_t i = 0; i < left.size(); ++i) {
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
        for (size_t i = 0; i < right.size(); ++i) {
            left[i] = right[i] ^ feistelOutput[i];
        }
        
        right = temp;
    }
    
    return joinBlocks(left, right);
}

ByteArray FeistelNetwork::encrypt(const ByteArray& block) {
    if (block.size() != blockSize_) {
        throw std::runtime_error("Block size must be " + std::to_string(blockSize_) + " bytes");
    }
    RoundKeys roundKeys = keySchedule_->generateKeys(mainKey_, numRounds_);
    
    return encryptBlockFeistel(block, roundKeys);
}

ByteArray FeistelNetwork::decrypt(const ByteArray& block) {
    if (block.size() != blockSize_) {
        throw std::runtime_error("Block size must be " + std::to_string(blockSize_) + " bytes");
    }
    
    RoundKeys roundKeys = keySchedule_->generateKeys(mainKey_, numRounds_);
    
    return decryptBlockFeistel(block, roundKeys);
}

size_t FeistelNetwork::blockSize() const {
    return blockSize_;
}

// Реализация DES 

uint64_t DES::bytesToUint64(const ByteArray& bytes) {
    uint64_t result = 0;
    for (size_t i = 0; i < 8 && i < bytes.size(); ++i) {
        result = (result << 8) | bytes[i];
    }
    return result;
}

ByteArray DES::uint64ToBytes(uint64_t value) {
    ByteArray result(8);
    for (int i = 7; i >= 0; --i) {
        result[i] = value & 0xFF;
        value >>= 8;
    }
    return result;
}

uint64_t DES::permute(uint64_t data, const int* permutation, int n) {
    uint64_t result = 0;
    for (int i = 0; i < n; ++i) {
        int bit_pos = permutation[i] - 1;
        if (data & (1ULL << (63 - bit_pos))) {
            result |= (1ULL << (n - 1 - i));
        }
    }
    return result;
}

DES::DES(const ByteArray& key) : mainKey_(key) {
    if (key.size() != 8) {
        throw std::runtime_error("DES requires 8-byte key");
    }
    
    auto feistelFunction = std::make_unique<DESFeistelFunction>();
    auto keySchedule = std::make_unique<DESKeySchedule>();
    
    feistelNetwork_ = std::make_unique<FeistelNetwork>(
        std::move(feistelFunction),
        std::move(keySchedule),
        mainKey_,
        16,  // DES использует 16 раундов
        8    // DES использует 8-байтовые блоки
    );
}

ByteArray DES::encrypt(const ByteArray& block) {
    if (block.size() != 8) {
        throw std::runtime_error("DES requires 8-byte blocks");
    }
    
    // Начальная перестановка IP
    uint64_t data = bytesToUint64(block);
    data = permute(data, IP, 64);
    
    ByteArray permutedBlock = uint64ToBytes(data);
    
    // Шифрование с помощью сети Фейстеля
    ByteArray encrypted = feistelNetwork_->encrypt(permutedBlock);
    
    // Конечная перестановка FP
    data = bytesToUint64(encrypted);
    data = permute(data, FP, 64);
    
    return uint64ToBytes(data);
}

ByteArray DES::decrypt(const ByteArray& block) {
    if (block.size() != 8) {
        throw std::runtime_error("DES requires 8-byte blocks");
    }
    
    // Начальная перестановка IP
    uint64_t data = bytesToUint64(block);
    data = permute(data, IP, 64);
    
    ByteArray permutedBlock = uint64ToBytes(data);
    
    // Дешифрование с помощью сети Фейстеля
    ByteArray decrypted = feistelNetwork_->decrypt(permutedBlock);
    
    // Конечная перестановка FP
    data = bytesToUint64(decrypted);
    data = permute(data, FP, 64);
    
    return uint64ToBytes(data);
}

size_t DES::blockSize() const {
    return 8;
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