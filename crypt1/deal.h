#ifndef DEAL_H
#define DEAL_H

#include "interfaces.h"
#include "feistel_network.h"
#include "des.h"
#include <vector>
#include <memory>

class DESAsRoundFunction : public IEncryptionTransform {
private:
    std::unique_ptr<DES> des_;
    std::vector<uint8_t> fixed_key_;

public:
    DESAsRoundFunction(const std::vector<uint8_t>& fixed_key);
    std::vector<uint8_t> encryptBlock(const std::vector<uint8_t>& input_block, 
                                     const std::vector<uint8_t>& round_key) override;
};

class DEALKeyExpansion : public IKeyExpansion {
private:
    size_t key_size_;

public:
    DEALKeyExpansion(size_t key_size = 128);
    std::vector<std::vector<uint8_t>> generateRoundKeys(const std::vector<uint8_t>& input_key) override;
};

class DEAL : public ISymmetricAlgorithm {
private:
    std::unique_ptr<FeistelNetwork> feistel_;
    size_t key_size_;
    size_t block_size_;

public:
    DEAL(size_t key_size = 128);
    void setKey(const std::vector<uint8_t>& key) override;
    std::vector<uint8_t> encrypt(const std::vector<uint8_t>& data) override;
    std::vector<uint8_t> decrypt(const std::vector<uint8_t>& data) override;
};

#endif