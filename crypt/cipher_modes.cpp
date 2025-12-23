#include "cipher_modes.h"
#include <stdexcept>
#include <iostream>

ByteArray Padding::addPadding(const ByteArray& data, size_t blockSize) {
    if (data.empty()) return data;
    
    size_t paddingSize = blockSize - (data.size() % blockSize);
    if (paddingSize == blockSize) paddingSize = 0;
    
    if (paddingSize == 0) return data;
    
    ByteArray padded = data;
    for (size_t i = 0; i < paddingSize; ++i) {
        padded.push_back(static_cast<uint8_t>(paddingSize));
    }
    
    return padded;
}

ByteArray Padding::removePadding(const ByteArray& data) {
    if (data.empty()) return data;
    
    uint8_t paddingSize = data.back();
    
    if (paddingSize == 0 || paddingSize > data.size()) {
        return data;
    }
    
    bool validPadding = true;
    for (size_t i = data.size() - paddingSize; i < data.size(); ++i) {
        if (data[i] != paddingSize) {
            validPadding = false;
            break;
        }
    }
    
    return validPadding ? ByteArray(data.begin(), data.end() - paddingSize) : data;
}

// ECB Mode Implementation
ECBMode::ECBMode(std::unique_ptr<IBlockCipher> cipher) 
    : cipher_(std::move(cipher)) {}

ByteArray ECBMode::encrypt(const ByteArray& data) {
    if (data.empty()) return data;
    
    ByteArray padded = Padding::addPadding(data, cipher_->blockSize());
    ByteArray result;
    result.reserve(padded.size());
    
    for (size_t i = 0; i < padded.size(); i += cipher_->blockSize()) {
        ByteArray block(padded.begin() + i, 
                       padded.begin() + i + cipher_->blockSize());
        ByteArray encrypted = cipher_->encryptBlock(block);
        result.insert(result.end(), encrypted.begin(), encrypted.end());
    }
    
    return result;
}

ByteArray ECBMode::decrypt(const ByteArray& data) {
    if (data.empty()) return data;
    
    if (data.size() % cipher_->blockSize() != 0) {
        throw std::invalid_argument("Data size must be multiple of block size");
    }
    
    ByteArray result;
    result.reserve(data.size());
    
    for (size_t i = 0; i < data.size(); i += cipher_->blockSize()) {
        ByteArray block(data.begin() + i, 
                       data.begin() + i + cipher_->blockSize());
        ByteArray decrypted = cipher_->decryptBlock(block);
        result.insert(result.end(), decrypted.begin(), decrypted.end());
    }
    
    return Padding::removePadding(result);
}

// CBC Mode Implementation
CBCMode::CBCMode(std::unique_ptr<IBlockCipher> cipher, const ByteArray& iv)
    : cipher_(std::move(cipher)), iv_(iv) {
    if (iv_.size() != cipher_->blockSize()) {
        throw std::invalid_argument("IV size must match block size");
    }
}

ByteArray CBCMode::encrypt(const ByteArray& data) {
    if (data.empty()) return data;
    
    ByteArray padded = Padding::addPadding(data, cipher_->blockSize());
    ByteArray result;
    result.reserve(padded.size());
    ByteArray prevBlock = iv_;
    
    for (size_t i = 0; i < padded.size(); i += cipher_->blockSize()) {
        ByteArray block(padded.begin() + i, 
                       padded.begin() + i + cipher_->blockSize());
        
        for (size_t j = 0; j < block.size(); ++j) {
            block[j] ^= prevBlock[j];
        }
        
        ByteArray encrypted = cipher_->encryptBlock(block);
        result.insert(result.end(), encrypted.begin(), encrypted.end());
        prevBlock = encrypted;
    }
    
    return result;
}

ByteArray CBCMode::decrypt(const ByteArray& data) {
    if (data.empty()) return data;
    
    if (data.size() % cipher_->blockSize() != 0) {
        throw std::invalid_argument("Data size must be multiple of block size");
    }
    
    ByteArray result;
    result.reserve(data.size());
    ByteArray prevBlock = iv_;
    
    for (size_t i = 0; i < data.size(); i += cipher_->blockSize()) {
        ByteArray block(data.begin() + i, 
                       data.begin() + i + cipher_->blockSize());
        
        ByteArray decrypted = cipher_->decryptBlock(block);
        
        for (size_t j = 0; j < decrypted.size(); ++j) {
            decrypted[j] ^= prevBlock[j];
        }
        
        result.insert(result.end(), decrypted.begin(), decrypted.end());
        prevBlock = block;
    }
    
    return Padding::removePadding(result);
}

void CBCMode::setIV(const ByteArray& iv) {
    if (iv.size() != cipher_->blockSize()) {
        throw std::invalid_argument("IV size must match block size");
    }
    iv_ = iv;
}

// CFB Mode Implementation
CFBMode::CFBMode(std::unique_ptr<IBlockCipher> cipher, const ByteArray& iv)
    : cipher_(std::move(cipher)), iv_(iv) {
    if (iv_.size() != cipher_->blockSize()) {
        throw std::invalid_argument("IV size must match block size");
    }
}

ByteArray CFBMode::encrypt(const ByteArray& data) {
    if (data.empty()) return data;
    
    ByteArray result;
    result.reserve(data.size());
    ByteArray shiftRegister = iv_;
    
    for (size_t i = 0; i < data.size(); i += cipher_->blockSize()) {
        ByteArray keystream = cipher_->encryptBlock(shiftRegister);
        
        size_t blockSize = std::min(cipher_->blockSize(), data.size() - i);
        ByteArray plaintextBlock(data.begin() + i, data.begin() + i + blockSize);
        
        ByteArray ciphertextBlock(blockSize);
        for (size_t j = 0; j < blockSize; ++j) {
            ciphertextBlock[j] = plaintextBlock[j] ^ keystream[j];
        }
        
        result.insert(result.end(), ciphertextBlock.begin(), ciphertextBlock.end());
        
        if (blockSize == cipher_->blockSize()) {
            shiftRegister = ciphertextBlock;
        } else {
            shiftRegister.erase(shiftRegister.begin(), shiftRegister.begin() + blockSize);
            shiftRegister.insert(shiftRegister.end(), ciphertextBlock.begin(), ciphertextBlock.end());
        }
    }
    
    return result;
}

ByteArray CFBMode::decrypt(const ByteArray& data) {
    if (data.empty()) return data;
    
    ByteArray result;
    result.reserve(data.size());
    ByteArray shiftRegister = iv_;
    
    for (size_t i = 0; i < data.size(); i += cipher_->blockSize()) {
        
        ByteArray keystream = cipher_->encryptBlock(shiftRegister);
        
        size_t blockSize = std::min(cipher_->blockSize(), data.size() - i);
        ByteArray ciphertextBlock(data.begin() + i, data.begin() + i + blockSize);
        
        ByteArray plaintextBlock(blockSize);
        for (size_t j = 0; j < blockSize; ++j) {
            plaintextBlock[j] = ciphertextBlock[j] ^ keystream[j];
        }
        
        result.insert(result.end(), plaintextBlock.begin(), plaintextBlock.end());
        
        if (blockSize == cipher_->blockSize()) {
            shiftRegister = ciphertextBlock;
        } else {
            shiftRegister.erase(shiftRegister.begin(), shiftRegister.begin() + blockSize);
            shiftRegister.insert(shiftRegister.end(), ciphertextBlock.begin(), ciphertextBlock.end());
        }
    }
    
    return result;
}

void CFBMode::setIV(const ByteArray& iv) {
    if (iv.size() != cipher_->blockSize()) {
        throw std::invalid_argument("IV size must match block size");
    }
    iv_ = iv;
}

// OFB Mode Implementation
OFBMode::OFBMode(std::unique_ptr<IBlockCipher> cipher, const ByteArray& iv)
    : cipher_(std::move(cipher)), iv_(iv) {
    if (iv_.size() != cipher_->blockSize()) {
        throw std::invalid_argument("IV size must match block size");
    }
}

ByteArray OFBMode::encrypt(const ByteArray& data) {
    if (data.empty()) return data;
    
    ByteArray result;
    result.reserve(data.size());
    ByteArray feedback = iv_;
    
    for (size_t i = 0; i < data.size(); i += cipher_->blockSize()) {
        feedback = cipher_->encryptBlock(feedback);
        
        size_t blockSize = std::min(cipher_->blockSize(), data.size() - i);
        ByteArray block(data.begin() + i, data.begin() + i + blockSize);
        
        ByteArray encrypted(blockSize);
        for (size_t j = 0; j < blockSize; ++j) {
            encrypted[j] = block[j] ^ feedback[j];
        }
        
        result.insert(result.end(), encrypted.begin(), encrypted.end());
    }
    
    return result;
}

ByteArray OFBMode::decrypt(const ByteArray& data) {
    return encrypt(data); // OFB is symmetric
}

void OFBMode::setIV(const ByteArray& iv) {
    if (iv.size() != cipher_->blockSize()) {
        throw std::invalid_argument("IV size must match block size");
    }
    iv_ = iv;
}

void CTRMode::incrementCounter() {
    for (size_t i = 0; i < counter_.size(); ++i) {
        if (++counter_[i] != 0) break;
    }
}

CTRMode::CTRMode(std::unique_ptr<IBlockCipher> cipher, const ByteArray& counter)
    : cipher_(std::move(cipher)), counter_(counter) {
    if (counter_.size() != cipher_->blockSize()) {
        throw std::invalid_argument("Counter size must match block size");
    }
}

ByteArray CTRMode::encrypt(const ByteArray& data) {
    if (data.empty()) return data;
    
    ByteArray result;
    result.reserve(data.size());
    ByteArray currentCounter = counter_;
    
    for (size_t i = 0; i < data.size(); i += cipher_->blockSize()) {
        ByteArray keystream = cipher_->encryptBlock(currentCounter);
        
        size_t bytesToProcess = std::min(cipher_->blockSize(), data.size() - i);
        ByteArray inputBlock(data.begin() + i, data.begin() + i + bytesToProcess);
        
        ByteArray outputBlock(bytesToProcess);
        for (size_t j = 0; j < bytesToProcess; ++j) {
            outputBlock[j] = inputBlock[j] ^ keystream[j];
        }
        
        result.insert(result.end(), outputBlock.begin(), outputBlock.end());
    
        incrementCounter();
    }
    
    return result;
}

ByteArray CTRMode::decrypt(const ByteArray& data) {
    ByteArray currentCounter = counter_;
    ByteArray result;
    result.reserve(data.size());
    
    for (size_t i = 0; i < data.size(); i += cipher_->blockSize()) {
        ByteArray keystream = cipher_->encryptBlock(currentCounter);
        
        size_t bytesToProcess = std::min(cipher_->blockSize(), data.size() - i);
        ByteArray inputBlock(data.begin() + i, data.begin() + i + bytesToProcess);
        
        ByteArray outputBlock(bytesToProcess);
        for (size_t j = 0; j < bytesToProcess; ++j) {
            outputBlock[j] = inputBlock[j] ^ keystream[j];
        }
        
        result.insert(result.end(), outputBlock.begin(), outputBlock.end());
        
        incrementCounter();
    }
    
    return result;
}

void CTRMode::setIV(const ByteArray& iv) {
    if (iv.size() != cipher_->blockSize()) {
        throw std::invalid_argument("IV size must match block size");
    }
    counter_ = iv;
}

std::unique_ptr<ICipherMode> CipherModeFactory::createMode(
    CipherModeType mode,
    std::unique_ptr<IBlockCipher> cipher,
    const ByteArray& iv) {
    
    switch (mode) {
        case CipherModeType::ECB:
            return std::make_unique<ECBMode>(std::move(cipher));
        case CipherModeType::CBC:
            return std::make_unique<CBCMode>(std::move(cipher), iv);
        case CipherModeType::CFB:
            return std::make_unique<CFBMode>(std::move(cipher), iv);
        case CipherModeType::OFB:
            return std::make_unique<OFBMode>(std::move(cipher), iv);
        case CipherModeType::CTR:
            return std::make_unique<CTRMode>(std::move(cipher), iv);
        default:
            throw std::invalid_argument("Unknown cipher mode");
    }
}