#ifndef INTERFACES_H
#define INTERFACES_H

#include <vector>
#include <cstdint>
#include <memory>

using ByteArray = std::vector<uint8_t>;

class IKeyGenerator {
public:
    virtual ~IKeyGenerator() = default;
    virtual ByteArray generateKey() = 0;
    virtual bool validateKey(const ByteArray& key) = 0;
};

class IBlockCipher {
public:
    virtual ~IBlockCipher() = default;
    virtual ByteArray encryptBlock(const ByteArray& block) = 0;
    virtual ByteArray decryptBlock(const ByteArray& block) = 0;
    virtual size_t blockSize() const = 0;
};

class ICipherMode {
public:
    virtual ~ICipherMode() = default;
    virtual ByteArray encrypt(const ByteArray& data) = 0;
    virtual ByteArray decrypt(const ByteArray& data) = 0;
    virtual void setIV(const ByteArray& iv) = 0;
};

class IFileProcessor {
public:
    virtual ~IFileProcessor() = default;
    virtual void encryptFile(const std::string& inputPath, const std::string& outputPath) = 0;
    virtual void decryptFile(const std::string& inputPath, const std::string& outputPath) = 0;
};

#endif