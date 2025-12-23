#ifndef INTERFACES_H
#define INTERFACES_H

#include <vector>
#include <cstdint>

class IKeyExpansion {
public:
    virtual ~IKeyExpansion() = default;
    virtual std::vector<std::vector<uint8_t>> generateRoundKeys(const std::vector<uint8_t>& input_key) = 0;
};

class IEncryptionTransform {
public:
    virtual ~IEncryptionTransform() = default;
    virtual std::vector<uint8_t> encryptBlock(const std::vector<uint8_t>& input_block, 
                                             const std::vector<uint8_t>& round_key) = 0;
};

class ISymmetricAlgorithm {
public:
    virtual ~ISymmetricAlgorithm() = default;
    virtual void setKey(const std::vector<uint8_t>& key) = 0;
    virtual std::vector<uint8_t> encrypt(const std::vector<uint8_t>& data) = 0;
    virtual std::vector<uint8_t> decrypt(const std::vector<uint8_t>& data) = 0;
};

#endif