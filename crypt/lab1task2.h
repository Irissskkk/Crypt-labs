#ifndef LAB1TASK2_H
#define LAB1TASK2_H

#include <vector>
#include <memory>
#include <future>
#include <string>
#include <cstdint>
#include <iostream>
#include <fstream>
#include <algorithm>
#include <random>
#include <thread>
#include <stdexcept>
#include <iomanip>

using ByteArray = std::vector<uint8_t>;
using RoundKeys = std::vector<ByteArray>;

class IKeyExpansion {
public:
    virtual ~IKeyExpansion() = default;
    virtual RoundKeys expandKey(const ByteArray& key) = 0;
};

class IBlockCipher {
public:
    virtual ~IBlockCipher() = default;
    virtual ByteArray encryptBlock(const ByteArray& block, const ByteArray& roundKey) = 0;
    virtual ByteArray decryptBlock(const ByteArray& block, const ByteArray& roundKey) = 0;
    virtual size_t blockSize() const = 0;
};

class ISymmetricAlgorithm {
public:
    virtual ~ISymmetricAlgorithm() = default;
    virtual void setKey(const ByteArray& key) = 0;
    virtual ByteArray encrypt(const ByteArray& data) = 0;
    virtual ByteArray decrypt(const ByteArray& data) = 0;
    virtual size_t blockSize() const = 0;
};

enum class CipherMode {
    ECB, CBC, PCBC, CFB, OFB, CTR, RandomDelta
};

enum class PaddingMode {
    Zeros, ANSI_X923, PKCS7, ISO_10126
};

class PaddingUtils {
public:
    static ByteArray addPadding(const ByteArray& data, PaddingMode mode, size_t blockSize);
    static ByteArray removePadding(const ByteArray& data, PaddingMode mode);
};

class ParallelUtils {
public:
    template<typename Func>
    static std::vector<std::future<void>> parallelFor(size_t start, size_t end, size_t chunkSize, Func func);
};

class SimpleKeyExpansion : public IKeyExpansion {
public:
    RoundKeys expandKey(const ByteArray& key) override;
};

class SimpleBlockCipher : public IBlockCipher {
public:
    ByteArray encryptBlock(const ByteArray& block, const ByteArray& roundKey) override;
    ByteArray decryptBlock(const ByteArray& block, const ByteArray& roundKey) override;
    size_t blockSize() const override;
};

class ExampleCipher : public ISymmetricAlgorithm {
private:
    std::unique_ptr<IKeyExpansion> keyExpansion_;
    std::unique_ptr<IBlockCipher> blockCipher_;
    RoundKeys roundKeys_;
    size_t blockSize_;
    
public:
    ExampleCipher(std::unique_ptr<IKeyExpansion> keyExpansion,
                  std::unique_ptr<IBlockCipher> blockCipher);
    
    void setKey(const ByteArray& key) override;
    ByteArray encrypt(const ByteArray& data) override;
    ByteArray decrypt(const ByteArray& data) override;
    size_t blockSize() const override;
};

class CipherContext {
private:
    std::unique_ptr<ISymmetricAlgorithm> algorithm_;
    CipherMode mode_;
    PaddingMode paddingMode_;
    ByteArray iv_;
    ByteArray key_;
    size_t blockSize_;
    
    ByteArray encryptData(const ByteArray& data);
    ByteArray decryptData(const ByteArray& data);
    ByteArray encryptECB(const ByteArray& data);
    ByteArray decryptECB(const ByteArray& data);
    ByteArray encryptCBC(const ByteArray& data);
    ByteArray decryptCBC(const ByteArray& data);
    ByteArray encryptPCBC(const ByteArray& data);
    ByteArray decryptPCBC(const ByteArray& data);
    ByteArray encryptCFB(const ByteArray& data);
    ByteArray decryptCFB(const ByteArray& data);
    ByteArray encryptOFB(const ByteArray& data);
    ByteArray decryptOFB(const ByteArray& data);
    ByteArray encryptCTR(const ByteArray& data);
    ByteArray decryptCTR(const ByteArray& data);
    ByteArray encryptRandomDelta(const ByteArray& data);
    ByteArray decryptRandomDelta(const ByteArray& data);
    void incrementCounter(ByteArray& counter);
    void processFile(const std::string& inputPath, const std::string& outputPath, bool encrypt);
    
public:
    CipherContext(std::unique_ptr<ISymmetricAlgorithm> algorithm,
                  CipherMode mode,
                  PaddingMode paddingMode,
                  const ByteArray& iv = {},
                  const std::vector<std::string>& additionalParams = {});
    
    std::future<ByteArray> encryptAsync(const ByteArray& data);
    std::future<ByteArray> decryptAsync(const ByteArray& data);
    std::future<void> encryptFileAsync(const std::string& inputPath, const std::string& outputPath);
    std::future<void> decryptFileAsync(const std::string& inputPath, const std::string& outputPath);
    
    void encrypt(const ByteArray& data, ByteArray& result);
    void decrypt(const ByteArray& data, ByteArray& result);
    
    void setKey(const ByteArray& key);
};

void printHex(const std::string& label, const ByteArray& data);
void createTestFile();
void testMemoryOperations();
void testFileOperations();
void testPaddingModes();
void demonstrateAllModes();

#endif