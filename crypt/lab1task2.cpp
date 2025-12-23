#include "lab1task2.h"

template<typename Func>
std::vector<std::future<void>> ParallelUtils::parallelFor(size_t start, size_t end, size_t chunkSize, Func func) {
    std::vector<std::future<void>> futures;
    for (size_t i = start; i < end; i += chunkSize) {
        size_t chunkEnd = std::min(i + chunkSize, end);
        futures.push_back(std::async(std::launch::async, [i, chunkEnd, func]() {
            for (size_t j = i; j < chunkEnd; ++j) {
                func(j);
            }
        }));
    }
    return futures;
}

RoundKeys SimpleKeyExpansion::expandKey(const ByteArray& key) {
    RoundKeys roundKeys;
    int round = 0;
    for (round; round < 4; ++round) {
        ByteArray roundKey = key;
        for (size_t i = 0; i < roundKey.size(); ++i) {
            roundKey[i] ^= (round * 0x11 + i * 0x37); 
        }
        roundKeys.push_back(roundKey);
    }
    return roundKeys;
}

ByteArray SimpleBlockCipher::encryptBlock(const ByteArray& block, const ByteArray& roundKey) {
    ByteArray result(block.size());
    size_t i = 0;
    for (i; i < block.size(); ++i) {
        result[i] = block[i] ^ roundKey[i % roundKey.size()];
        result[i] = (result[i] << 4) | (result[i] >> 4); 
    }
    return result;
}

ByteArray SimpleBlockCipher::decryptBlock(const ByteArray& block, const ByteArray& roundKey) {
    ByteArray result(block.size());
    size_t i = 0;
    for (i; i < block.size(); ++i) {
        uint8_t temp = block[i];
        temp = (temp >> 4) | (temp << 4); 
        result[i] = temp ^ roundKey[i % roundKey.size()]; 
    }
    return result;
}

size_t SimpleBlockCipher::blockSize() const {
    return 8; 
}


ExampleCipher::ExampleCipher(std::unique_ptr<IKeyExpansion> keyExpansion, std::unique_ptr<IBlockCipher> blockCipher): keyExpansion_(std::move(keyExpansion)), blockCipher_(std::move(blockCipher)), blockSize_(blockCipher_->blockSize()) {}

void ExampleCipher::setKey(const ByteArray& key) {
    roundKeys_ = keyExpansion_->expandKey(key);
}

ByteArray ExampleCipher::encrypt(const ByteArray& data) {
    if (roundKeys_.empty()) {
        throw std::runtime_error("Key not set");
    }
    
    ByteArray result;
    size_t numBlocks = (data.size() + blockSize_ - 1) / blockSize_;
    
    for (size_t i = 0; i < numBlocks; ++i) {
        size_t start = i * blockSize_;
        size_t end = std::min(start + blockSize_, data.size());
        ByteArray block(data.begin() + start, data.begin() + end);
        
        if (block.size() < blockSize_) {
            block.resize(blockSize_, 0);
        }
        
        ByteArray encrypted = blockCipher_->encryptBlock(block, roundKeys_[0]);
        result.insert(result.end(), encrypted.begin(), encrypted.end());
    }
    
    return result;
}

ByteArray ExampleCipher::decrypt(const ByteArray& data) {
    if (roundKeys_.empty()) {
        throw std::runtime_error("Key not set");
    }
    
    if (data.size() % blockSize_ != 0) {
        throw std::runtime_error("Data size must be multiple of block size");
    }
    
    ByteArray result;
    size_t numBlocks = data.size() / blockSize_;
    
    for (size_t i = 0; i < numBlocks; ++i) {
        size_t start = i * blockSize_;
        ByteArray block(data.begin() + start, data.begin() + start + blockSize_);
        
        // Используем первый раундовый ключ для простоты
        ByteArray decrypted = blockCipher_->decryptBlock(block, roundKeys_[0]);
        result.insert(result.end(), decrypted.begin(), decrypted.end());
    }
    
    return result;
}

size_t ExampleCipher::blockSize() const {
    return blockSize_;
}

CipherContext::CipherContext(std::unique_ptr<ISymmetricAlgorithm> algorithm, CipherMode mode, PaddingMode paddingMode, const ByteArray& iv, const std::vector<std::string>& additionalParams): algorithm_(std::move(algorithm)), mode_(mode), paddingMode_(paddingMode), iv_(iv), blockSize_(algorithm_->blockSize()) {
    
    if (iv_.empty()) {
        iv_.resize(blockSize_, 0);
    } else if (iv_.size() != blockSize_) {
        throw std::runtime_error("IV size must match block size");
    }
}

ByteArray CipherContext::encryptData(const ByteArray& data) {
    switch (mode_) {
        case CipherMode::ECB: return encryptECB(data);
        case CipherMode::CBC: return encryptCBC(data);
        case CipherMode::PCBC: return encryptPCBC(data);
        case CipherMode::CFB: return encryptCFB(data);
        case CipherMode::OFB: return encryptOFB(data);
        case CipherMode::CTR: return encryptCTR(data);
        case CipherMode::RandomDelta: return encryptRandomDelta(data);
        default: throw std::runtime_error("Unsupported cipher mode");
    }
}

ByteArray CipherContext::decryptData(const ByteArray& data) {
    switch (mode_) {
        case CipherMode::ECB: return decryptECB(data);
        case CipherMode::CBC: return decryptCBC(data);
        case CipherMode::PCBC: return decryptPCBC(data);
        case CipherMode::CFB: return decryptCFB(data);
        case CipherMode::OFB: return decryptOFB(data);
        case CipherMode::CTR: return decryptCTR(data);
        case CipherMode::RandomDelta: return decryptRandomDelta(data);
        default: throw std::runtime_error("Unsupported cipher mode");
    }
}

ByteArray CipherContext::encryptECB(const ByteArray& data) {
    ByteArray padded = PaddingUtils::addPadding(data, paddingMode_, blockSize_);
    return algorithm_->encrypt(padded);
}

ByteArray CipherContext::decryptECB(const ByteArray& data) {
    ByteArray decrypted = algorithm_->decrypt(data);
    return PaddingUtils::removePadding(decrypted, paddingMode_);
}

ByteArray CipherContext::encryptCBC(const ByteArray& data) {
    ByteArray padded = PaddingUtils::addPadding(data, paddingMode_, blockSize_);
    ByteArray result;
    ByteArray prevBlock = iv_;
    
    size_t numBlocks = padded.size() / blockSize_;
    for (size_t i = 0; i < numBlocks; ++i) {
        ByteArray block(padded.begin() + i * blockSize_, 
                       padded.begin() + (i + 1) * blockSize_);
        
        for (size_t j = 0; j < blockSize_; ++j) {
            block[j] ^= prevBlock[j];
        }
        
        ByteArray encrypted = algorithm_->encrypt(block);
        result.insert(result.end(), encrypted.begin(), encrypted.end());
        prevBlock = encrypted;
    }
    
    return result;
}

ByteArray CipherContext::decryptCBC(const ByteArray& data) {
    ByteArray result;
    ByteArray prevBlock = iv_;
    
    size_t numBlocks = data.size() / blockSize_;
    for (size_t i = 0; i < numBlocks; ++i) {
        ByteArray block(data.begin() + i * blockSize_, 
                       data.begin() + (i + 1) * blockSize_);
        
        ByteArray decrypted = algorithm_->decrypt(block);
        
        // XOR с предыдущим зашифрованным блоком
        for (size_t j = 0; j < blockSize_; ++j) {
            decrypted[j] ^= prevBlock[j];
        }
        
        result.insert(result.end(), decrypted.begin(), decrypted.end());
        prevBlock = block;
    }
    
    return PaddingUtils::removePadding(result, paddingMode_);
}

ByteArray CipherContext::encryptPCBC(const ByteArray& data) {
    ByteArray padded = PaddingUtils::addPadding(data, paddingMode_, blockSize_);
    ByteArray result;
    ByteArray prevPlain = iv_;
    ByteArray prevCipher = iv_;
    
    size_t numBlocks = padded.size() / blockSize_;
    for (size_t i = 0; i < numBlocks; ++i) {
        ByteArray block(padded.begin() + i * blockSize_, 
                       padded.begin() + (i + 1) * blockSize_);
        
        // XOR plaintext ⊕ ciphertext
        ByteArray input(blockSize_);
        for (size_t j = 0; j < blockSize_; ++j) {
            input[j] = block[j] ^ (prevPlain[j] ^ prevCipher[j]);
        }
        
        ByteArray encrypted = algorithm_->encrypt(input);
        result.insert(result.end(), encrypted.begin(), encrypted.end());
        
        prevPlain = block;
        prevCipher = encrypted;
    }
    
    return result;
}

ByteArray CipherContext::decryptPCBC(const ByteArray& data) {
    ByteArray result;
    ByteArray prevPlain = iv_;
    ByteArray prevCipher = iv_;
    
    size_t numBlocks = data.size() / blockSize_;
    for (size_t i = 0; i < numBlocks; ++i) {
        ByteArray block(data.begin() + i * blockSize_, 
                       data.begin() + (i + 1) * blockSize_);
        
        ByteArray decrypted = algorithm_->decrypt(block);
        

        ByteArray plaintext(blockSize_);
        for (size_t j = 0; j < blockSize_; ++j) {
            plaintext[j] = decrypted[j] ^ (prevPlain[j] ^ prevCipher[j]);
        }
        
        result.insert(result.end(), plaintext.begin(), plaintext.end());
        
        prevPlain = plaintext;
        prevCipher = block;
    }
    
    return PaddingUtils::removePadding(result, paddingMode_);
}

ByteArray CipherContext::encryptCFB(const ByteArray& data) {
    ByteArray result;
    ByteArray shiftRegister = iv_;
    
    size_t numBlocks = (data.size() + blockSize_ - 1) / blockSize_;
    for (size_t i = 0; i < numBlocks; ++i) {
        // Шифруем регистр сдвига
        ByteArray encrypted = algorithm_->encrypt(shiftRegister);
        
        // XOR с открытым текстом
        size_t start = i * blockSize_;
        size_t end = std::min(start + blockSize_, data.size());
        ByteArray block(data.begin() + start, data.begin() + end);
        
        ByteArray ciphertext(block.size());
        for (size_t j = 0; j < block.size(); ++j) {
            ciphertext[j] = block[j] ^ encrypted[j];
        }
        
        result.insert(result.end(), ciphertext.begin(), ciphertext.end());
        
        // Обновляем регистр сдвига
        if (block.size() == blockSize_) {
            shiftRegister = ciphertext;
        } else {
            // Для последнего неполного блока
            shiftRegister.insert(shiftRegister.begin(), ciphertext.begin(), ciphertext.end());
            shiftRegister.erase(shiftRegister.begin() + block.size(), shiftRegister.end());
            shiftRegister.insert(shiftRegister.end(), blockSize_ - block.size(), 0);
        }
    }
    
    return result;
}

ByteArray CipherContext::decryptCFB(const ByteArray& data) {
    ByteArray result;
    ByteArray shiftRegister = iv_;
    
    size_t numBlocks = (data.size() + blockSize_ - 1) / blockSize_;
    for (size_t i = 0; i < numBlocks; ++i) {
        // Шифруем регистр сдвига
        ByteArray encrypted = algorithm_->encrypt(shiftRegister);
        
        // XOR с шифртекстом
        size_t start = i * blockSize_;
        size_t end = std::min(start + blockSize_, data.size());
        ByteArray block(data.begin() + start, data.begin() + end);
        
        ByteArray plaintext(block.size());
        for (size_t j = 0; j < block.size(); ++j) {
            plaintext[j] = block[j] ^ encrypted[j];
        }
        
        result.insert(result.end(), plaintext.begin(), plaintext.end());
        
        // Обновляем регистр сдвига
        if (block.size() == blockSize_) {
            shiftRegister = block;
        } else {
            shiftRegister.insert(shiftRegister.begin(), block.begin(), block.end());
            shiftRegister.erase(shiftRegister.begin() + block.size(), shiftRegister.end());
            shiftRegister.insert(shiftRegister.end(), blockSize_ - block.size(), 0);
        }
    }
    
    return result;
}

ByteArray CipherContext::encryptOFB(const ByteArray& data) {
    ByteArray result;
    ByteArray feedback = iv_;
    
    size_t numBlocks = (data.size() + blockSize_ - 1) / blockSize_;
    for (size_t i = 0; i < numBlocks; ++i) {
        // Генерируем ключевой поток
        feedback = algorithm_->encrypt(feedback);
        
        // XOR с открытым текстом
        size_t start = i * blockSize_;
        size_t end = std::min(start + blockSize_, data.size());
        ByteArray block(data.begin() + start, data.begin() + end);
        
        ByteArray ciphertext(block.size());
        for (size_t j = 0; j < block.size(); ++j) {
            ciphertext[j] = block[j] ^ feedback[j];
        }
        
        result.insert(result.end(), ciphertext.begin(), ciphertext.end());
    }
    
    return result;
}

ByteArray CipherContext::decryptOFB(const ByteArray& data) {
    // OFB режим симметричен для шифрования и дешифрования
    return encryptOFB(data);
}

void CipherContext::incrementCounter(ByteArray& counter) {
    for (int i = counter.size() - 1; i >= 0; --i) {
        if (++counter[i] != 0) break;
    }
}

ByteArray CipherContext::encryptCTR(const ByteArray& data) {
    ByteArray result;
    ByteArray counter = iv_;
    
    size_t numBlocks = (data.size() + blockSize_ - 1) / blockSize_;
    for (size_t i = 0; i < numBlocks; ++i) {
        // Шифруем счетчик
        ByteArray keyStream = algorithm_->encrypt(counter);
        
        // XOR с открытым текстом
        size_t start = i * blockSize_;
        size_t end = std::min(start + blockSize_, data.size());
        ByteArray block(data.begin() + start, data.begin() + end);
        
        ByteArray ciphertext(block.size());
        for (size_t j = 0; j < block.size(); ++j) {
            ciphertext[j] = block[j] ^ keyStream[j];
        }
        
        result.insert(result.end(), ciphertext.begin(), ciphertext.end());
        incrementCounter(counter);
    }
    
    return result;
}

ByteArray CipherContext::decryptCTR(const ByteArray& data) {
    // CTR режим симметричен для шифрования и дешифрования
    return encryptCTR(data);
}

ByteArray CipherContext::encryptRandomDelta(const ByteArray& data) {
    ByteArray padded = PaddingUtils::addPadding(data, paddingMode_, blockSize_);
    ByteArray result;
    
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<uint8_t> dis(0, 255);
    
    ByteArray delta(blockSize_);
    for (size_t i = 0; i < blockSize_; ++i) {
        delta[i] = dis(gen);
    }
    
    result.insert(result.end(), delta.begin(), delta.end());
    
    size_t numBlocks = padded.size() / blockSize_;
    for (size_t i = 0; i < numBlocks; ++i) {
        ByteArray block(padded.begin() + i * blockSize_, 
                       padded.begin() + (i + 1) * blockSize_);
        
        // Применяем дельту
        for (size_t j = 0; j < blockSize_; ++j) {
            block[j] ^= delta[j];
        }
        
        ByteArray encrypted = algorithm_->encrypt(block);
        result.insert(result.end(), encrypted.begin(), encrypted.end());
    }
    
    return result;
}

ByteArray CipherContext::decryptRandomDelta(const ByteArray& data) {
    if (data.size() < blockSize_) {
        throw std::runtime_error("Invalid data size for RandomDelta mode");
    }
    
    // Извлекаем дельту
    ByteArray delta(data.begin(), data.begin() + blockSize_);
    ByteArray encryptedData(data.begin() + blockSize_, data.end());
    
    ByteArray decrypted = algorithm_->decrypt(encryptedData);
    
    // Применяем дельту обратно
    size_t numBlocks = decrypted.size() / blockSize_;
    for (size_t i = 0; i < numBlocks; ++i) {
        for (size_t j = 0; j < blockSize_; ++j) {
            decrypted[i * blockSize_ + j] ^= delta[j];
        }
    }
    
    return PaddingUtils::removePadding(decrypted, paddingMode_);
}

void CipherContext::processFile(const std::string& inputPath, const std::string& outputPath, bool encrypt) {
    std::ifstream inputFile(inputPath, std::ios::binary);
    std::ofstream outputFile(outputPath, std::ios::binary);
    
    if (!inputFile) throw std::runtime_error("Cannot open input file: " + inputPath);
    if (!outputFile) throw std::runtime_error("Cannot open output file: " + outputPath);
    
    ByteArray fileData((std::istreambuf_iterator<char>(inputFile)),
                      std::istreambuf_iterator<char>());
    
    ByteArray result;
    if (encrypt) {
        result = encryptData(fileData);
    } else {
        result = decryptData(fileData);
    }
    
    outputFile.write(reinterpret_cast<const char*>(result.data()), result.size());
    
    inputFile.close();
    outputFile.close();
}

std::future<ByteArray> CipherContext::encryptAsync(const ByteArray& data) {
    return std::async(std::launch::async, [this, data]() {
        return encryptData(data);
    });
}

std::future<ByteArray> CipherContext::decryptAsync(const ByteArray& data) {
    return std::async(std::launch::async, [this, data]() {
        return decryptData(data);
    });
}

std::future<void> CipherContext::encryptFileAsync(const std::string& inputPath, const std::string& outputPath) {
    return std::async(std::launch::async, [this, inputPath, outputPath]() {
        processFile(inputPath, outputPath, true);
    });
}

std::future<void> CipherContext::decryptFileAsync(const std::string& inputPath, const std::string& outputPath) {
    return std::async(std::launch::async, [this, inputPath, outputPath]() {
        processFile(inputPath, outputPath, false);
    });
}

void CipherContext::encrypt(const ByteArray& data, ByteArray& result) {
    result = encryptData(data);
}

void CipherContext::decrypt(const ByteArray& data, ByteArray& result) {
    result = decryptData(data);
}

void CipherContext::setKey(const ByteArray& key) {
    key_ = key;
    algorithm_->setKey(key);
}

// Реализация методов PaddingUtils
ByteArray PaddingUtils::addPadding(const ByteArray& data, PaddingMode mode, size_t blockSize) {
    if (data.size() % blockSize == 0) return data;
    
    size_t paddingSize = blockSize - (data.size() % blockSize);
    ByteArray padded = data;
    
    switch (mode) {
        case PaddingMode::Zeros:
            padded.insert(padded.end(), paddingSize, 0);
            break;
            
        case PaddingMode::ANSI_X923:
            padded.insert(padded.end(), paddingSize - 1, 0);
            padded.push_back(static_cast<uint8_t>(paddingSize));
            break;
            
        case PaddingMode::PKCS7:
            padded.insert(padded.end(), paddingSize, static_cast<uint8_t>(paddingSize));
            break;
            
        case PaddingMode::ISO_10126: {
            std::random_device rd;
            std::mt19937 gen(rd());
            std::uniform_int_distribution<uint8_t> dis(0, 255);
            
            for (size_t i = 0; i < paddingSize - 1; ++i) {
                padded.push_back(dis(gen));
            }
            padded.push_back(static_cast<uint8_t>(paddingSize));
            break;
        }
    }
    
    return padded;
}

ByteArray PaddingUtils::removePadding(const ByteArray& data, PaddingMode mode) {
    if (data.empty()) return data;
    
    uint8_t paddingSize = data.back();
    
    switch (mode) {
        case PaddingMode::PKCS7:
            for (size_t i = data.size() - paddingSize; i < data.size(); ++i) {
                if (data[i] != paddingSize) {
                    throw std::runtime_error("Invalid PKCS7 padding");
                }
            }
            break;
            
        case PaddingMode::ANSI_X923:
            for (size_t i = data.size() - paddingSize; i < data.size() - 1; ++i) {
                if (data[i] != 0) {
                    throw std::runtime_error("Invalid ANSI X.923 padding");
                }
            }
            if (data.back() != paddingSize) {
                throw std::runtime_error("Invalid ANSI X.923 padding");
            }
            break;
            
        case PaddingMode::ISO_10126:
            // Для ISO 10126 проверяем только последний байт
            if (data.back() > data.size()) {
                throw std::runtime_error("Invalid ISO 10126 padding");
            }
            break;
            
        case PaddingMode::Zeros:
            // Для zeros padding просто удаляем нули с конца
            paddingSize = 0;
            for (int i = data.size() - 1; i >= 0; --i) {
                if (data[i] != 0) {
                    paddingSize = data.size() - i - 1;
                    break;
                }
            }
            break;
    }
    
    if (paddingSize == 0 || paddingSize > data.size()) {
        return data;
    }
    
    return ByteArray(data.begin(), data.end() - paddingSize);
}