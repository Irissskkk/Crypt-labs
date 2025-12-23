#ifndef FEISTEL_NETWORK_H
#define FEISTEL_NETWORK_H

#include "interfaces.h"
#include <memory>
#include <vector>

class FeistelNetwork : public ISymmetricAlgorithm {
private:
    std::unique_ptr<IKeyExpansion> key_expansion_;
    std::unique_ptr<IEncryptionTransform> round_function_;
    std::vector<std::vector<uint8_t>> round_keys_;
    size_t num_rounds_;
    size_t block_size_;

public:
    FeistelNetwork(std::unique_ptr<IKeyExpansion> key_expansion,
                   std::unique_ptr<IEncryptionTransform> round_function,
                   size_t num_rounds,
                   size_t block_size = 8);
    
    void setKey(const std::vector<uint8_t>& key) override;
    std::vector<uint8_t> encrypt(const std::vector<uint8_t>& data) override;
    std::vector<uint8_t> decrypt(const std::vector<uint8_t>& data) override;
};

#endif