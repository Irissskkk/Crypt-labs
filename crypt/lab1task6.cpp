#include "lab1task6.h"
#include <algorithm>
#include <chrono>
#include <iostream>
#include <random>

ByteArray DEALFeistelFunction::simpleDESEncrypt(const ByteArray& data) {
    if (data.size() != 8) {
        throw std::runtime_error("SimpleDES requires 8-byte blocks");
    }
    
    ByteArray result(8);
    
    for (size_t i = 0; i < 8; ++i) {
        // XOR с ключом
        uint8_t val = data[i] ^ desKey_[i % desKey_.size()];
        
        // Нелинейное преобразование
        val = (val << 3) | (val >> 5);  // циклический сдвиг на 3 бита
        val = ~val;                     // инверсия битов
        val = (val << 2) | (val >> 6);  // циклический сдвиг на 2 бита
        
        result[i] = val;
    }
    
    for (size_t i = 0; i < 7; ++i) {
        result[i] ^= result[i + 1];
    }
    
    return result;
}

DEALFeistelFunction::DEALFeistelFunction(const ByteArray& desKey) : desKey_(desKey) {
    if (desKey_.size() < 8) {
        desKey_.resize(8, 0);
    }
}

ByteArray DEALFeistelFunction::apply(const ByteArray& halfBlock, const ByteArray& roundKey) {
    if (halfBlock.size() != 8) {
        throw std::runtime_error("DEAL F-function requires 8-byte half-block");
    }
    
    if (roundKey.size() != 8) {
        throw std::runtime_error("DEAL F-function requires 8-byte round key");
    }
    
    // В DEAL F-функция: F(X, K) = DES_K(X ⊕ K)
    ByteArray input(8);
    for (size_t i = 0; i < 8; ++i) {
        input[i] = halfBlock[i] ^ roundKey[i];
    }
    
    return simpleDESEncrypt(input);
}

DEALKeySchedule::DEALKeySchedule(const ByteArray& desKey, size_t keySize) 
    : desKey_(desKey), keySize_(keySize) {
    
    if (desKey_.size() < 8) {
        desKey_.resize(8, 0);
    }
    
    if (keySize_ != 16 && keySize_ != 24 && keySize_ != 32) {
        throw std::runtime_error("DEAL key size must be 16, 24, or 32 bytes");
    }
}

ByteArray DEALKeySchedule::simpleDESEncrypt(const ByteArray& data) {
    if (data.size() != 8) {
        throw std::runtime_error("SimpleDES requires 8-byte blocks");
    }
    
    ByteArray result(8);
    
    for (size_t i = 0; i < 8; ++i) {
        uint8_t val = data[i] ^ desKey_[i % desKey_.size()];
        val = (val << 3) | (val >> 5);
        val = ~val;
        val = (val << 2) | (val >> 6);
        result[i] = val;
    }
    
    for (size_t i = 0; i < 7; ++i) {
        result[i] ^= result[i + 1];
    }
    
    return result;
}

ByteArray DEALKeySchedule::generateConstant(size_t index) {
    ByteArray constant(8, 0);
    uint64_t value = static_cast<uint64_t>(index + 1) * 0x123456789ABCDEF;
    
    for (int i = 7; i >= 0; --i) {
        constant[i] = (value >> (i * 8)) & 0xFF;
    }
    
    return constant;
}

ByteArray DEALKeySchedule::mixKeys(const ByteArray& key1, const ByteArray& key2) {
    ByteArray result(8);
    
    ByteArray temp = simpleDESEncrypt(key1);
    
    for (size_t i = 0; i < 8; ++i) {
        result[i] = temp[i] ^ key2[i];
    }
    
    return result;
}

RoundKeys DEALKeySchedule::generateKeys(const ByteArray& mainKey, size_t numRounds) {
    if (mainKey.size() != keySize_) {
        throw std::runtime_error("Main key size mismatch for DEAL");
    }
    
    RoundKeys roundKeys;
    
    if (keySize_ == 16) { // DEAL-128
        // 6 раундов для DEAL-128
        for (size_t i = 0; i < 6; ++i) {
            ByteArray roundKey(8);
            for (size_t j = 0; j < 8; ++j) {
                roundKey[j] = mainKey[(i * 8 + j) % 16] ^ (i + 1);
            }
            roundKeys.push_back(roundKey);
        }
    } 
    else if (keySize_ == 24) { // DEAL-192
        // 6 раундов для DEAL-192
        for (size_t i = 0; i < 6; ++i) {
            ByteArray roundKey(8);
            for (size_t j = 0; j < 8; ++j) {
                roundKey[j] = mainKey[(i * 8 + j) % 24] ^ (i + 1) * 0x11;
            }
            roundKeys.push_back(roundKey);
        }
    }
    else if (keySize_ == 32) { // DEAL-256  
        // 8 раундов для DEAL-256
        for (size_t i = 0; i < 8; ++i) {
            ByteArray roundKey(8);
            for (size_t j = 0; j < 8; ++j) {
                roundKey[j] = mainKey[(i * 8 + j) % 32] ^ (i + 1) * 0x17;
            }
            roundKeys.push_back(roundKey);
        }
    }
    
    return roundKeys;
}

DEAL::DEAL(const ByteArray& key, KeySize keySize) 
    : keySize_(static_cast<size_t>(keySize)), blockSize_(16) {
    
    if (key.size() != keySize_) {
        throw std::runtime_error("Key size does not match selected DEAL variant");
    }
    
    mainKey_ = key;
    initializeCipher();
}

void DEAL::initializeCipher() {
    ByteArray desKey = mainKey_;
    if (desKey.size() > 8) {
        desKey.resize(8); // Берем первые 8 байт
    }
    
    auto feistelFunction = std::make_unique<DEALFeistelFunction>(desKey);
    auto keySchedule = std::make_unique<DEALKeySchedule>(desKey, keySize_);
    
    size_t numRounds;
    if (keySize_ == 16) numRounds = 6;      // DEAL-128
    else if (keySize_ == 24) numRounds = 6; // DEAL-192  
    else numRounds = 8;                     // DEAL-256
    
    feistelNetwork_ = std::make_unique<FeistelNetwork>(
        std::move(feistelFunction),
        std::move(keySchedule),
        numRounds,
        blockSize_
    );
}

void DEAL::setKey(const ByteArray& key) {
    if (key.size() != keySize_) {
        throw std::runtime_error("Key size does not match DEAL variant");
    }
    
    mainKey_ = key;
    initializeCipher();
}

ByteArray DEAL::encrypt(const ByteArray& data) {
    if (data.size() != blockSize_) {
        throw std::runtime_error("DEAL requires 16-byte blocks");
    }
    
    return feistelNetwork_->encrypt(data, mainKey_);
}

ByteArray DEAL::decrypt(const ByteArray& data) {
    if (data.size() != blockSize_) {
        throw std::runtime_error("DEAL requires 16-byte blocks");
    }
    
    return feistelNetwork_->decrypt(data, mainKey_);
}

size_t DEAL::blockSize() const {
    return blockSize_;
}

void testDEALBasic() {
    std::cout << "=== Testing DEAL Cipher (Basic) ===" << std::endl;
    
    // Тестируем DEAL-128 с разными данными
    ByteArray key128 = {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
                       0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10};
    ByteArray plaintext = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                          0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
    
    DEAL deal128(key128, DEAL::KeySize::DEAL128);
    
    std::cout << "DEAL-128 Test:" << std::endl;
    printHex("Plaintext", plaintext);
    
    ByteArray encrypted = deal128.encrypt(plaintext);
    printHex("Encrypted", encrypted);
    
    ByteArray decrypted = deal128.decrypt(encrypted);
    printHex("Decrypted", decrypted);
    
    bool success = (plaintext == decrypted);
    std::cout << "Decryption " << (success ? "SUCCESS" : "FAILED") << std::endl;
    
    ByteArray key192 = {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
                       0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10,
                       0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    DEAL deal192(key192, DEAL::KeySize::DEAL192);
    
    std::cout << "\nDEAL-192 Test:" << std::endl;
    encrypted = deal192.encrypt(plaintext);
    printHex("Encrypted", encrypted);
    
    decrypted = deal192.decrypt(encrypted);
    printHex("Decrypted", decrypted);
    
    success = (plaintext == decrypted);
    std::cout << "Decryption " << (success ? "SUCCESS" : "FAILED") << std::endl;
    
    ByteArray key256 = {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
                       0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10,
                       0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
                       0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00};
    DEAL deal256(key256, DEAL::KeySize::DEAL256);
    
    std::cout << "\nDEAL-256 Test:" << std::endl;
    encrypted = deal256.encrypt(plaintext);
    printHex("Encrypted", encrypted);
    
    decrypted = deal256.decrypt(encrypted);
    printHex("Decrypted", decrypted);
    
    success = (plaintext == decrypted);
    std::cout << "Decryption " << (success ? "SUCCESS" : "FAILED") << std::endl;
}

void testDEALWithModes() {
    std::cout << "\n=== DEAL with Cipher Modes ===" << std::endl;
    
    ByteArray key(16, 0x45);
    ByteArray iv(16, 0x00);
    
    ByteArray testData = stringToBytes("DEAL Cipher Test Data for encryption!");
    
    std::vector<CipherMode> modes = {CipherMode::ECB, CipherMode::CBC, CipherMode::CFB};
    std::vector<std::string> modeNames = {"ECB", "CBC", "CFB"};
    
    for (size_t i = 0; i < modes.size(); ++i) {
        std::cout << "\nMode: " << modeNames[i] << std::endl;
        
        try {
            CipherContext context(
                std::make_unique<DEAL>(key, DEAL::KeySize::DEAL128),
                modes[i],
                PaddingMode::PKCS7,
                iv
            );
            
            context.setKey(key);
            
            auto start = std::chrono::high_resolution_clock::now();
            
            ByteArray encrypted;
            context.encrypt(testData, encrypted);
            
            ByteArray decrypted;
            context.decrypt(encrypted, decrypted);
            
            auto end = std::chrono::high_resolution_clock::now();
            auto duration = std::chrono::duration_cast<std::chrono::microseconds>(end - start);
            
            bool success = (testData == decrypted);
            std::cout << "  Test " << (success ? "SUCCESS" : "FAILED");
            std::cout << " (" << duration.count() << " μs)" << std::endl;
            
            if (success && !encrypted.empty()) {
                std::cout << "  Data changed: " << (encrypted != testData ? "YES" : "NO") << std::endl;
            }
            
        } catch (const std::exception& e) {
            std::cout << "  ERROR: " << e.what() << std::endl;
        }
    }
}

void benchmarkDEAL() {
    std::cout << "\n=== DEAL Performance Benchmark ===" << std::endl;
    
    const size_t TEST_SIZE = 64 * 1024; 
    ByteArray testData(TEST_SIZE);
    
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<uint8_t> dis(0, 255);
    for (size_t i = 0; i < TEST_SIZE; ++i) {
        testData[i] = dis(gen);
    }
    
    ByteArray key128(16);
    for (size_t i = 0; i < 16; ++i) {
        key128[i] = dis(gen);
    }
    
    ByteArray iv(16, 0x00);
    
    std::cout << "DEAL-128 Benchmark:" << std::endl;
    
    try {
        CipherContext context(
            std::make_unique<DEAL>(key128, DEAL::KeySize::DEAL128),
            CipherMode::CBC,
            PaddingMode::Zeros,  
            iv
        );
        
        context.setKey(key128);
        
        auto start = std::chrono::high_resolution_clock::now();
        
        ByteArray encrypted;
        context.encrypt(testData, encrypted);
        
        auto mid = std::chrono::high_resolution_clock::now();
        
        ByteArray decrypted;
        context.decrypt(encrypted, decrypted);
        
        auto end = std::chrono::high_resolution_clock::now();
        
        auto encryptTime = std::chrono::duration_cast<std::chrono::milliseconds>(mid - start);
        auto decryptTime = std::chrono::duration_cast<std::chrono::milliseconds>(end - mid);
        
        double encryptSpeed = (TEST_SIZE / 1024.0) / (encryptTime.count() / 1000.0);
        double decryptSpeed = (TEST_SIZE / 1024.0) / (decryptTime.count() / 1000.0);
        
        if (decrypted.size() > testData.size()) {
            decrypted.resize(testData.size());
        }
        
        bool success = (testData == decrypted);
        
        std::cout << "  Encryption: " << encryptTime.count() << "ms (" 
                  << std::fixed << std::setprecision(2) << encryptSpeed << " KB/s)" << std::endl;
        std::cout << "  Decryption: " << decryptTime.count() << "ms (" 
                  << decryptSpeed << " KB/s)" << std::endl;
        std::cout << "  Integrity: " << (success ? "PASSED" : "FAILED") << std::endl;
        
    } catch (const std::exception& e) {
        std::cout << "  ERROR: " << e.what() << std::endl;
    }
}