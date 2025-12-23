#ifndef DES_H
#define DES_H

#include "interfaces.h"
#include "feistel_network.h"
#include "bit_permutation.h"
#include <vector>
#include <cstdint>

class DESKeyExpansion : public IKeyExpansion {
public:
    std::vector<std::vector<uint8_t>> generateRoundKeys(const std::vector<uint8_t>& input_key) override;
};

class DESRoundFunction : public IEncryptionTransform {
public:
    std::vector<uint8_t> encryptBlock(const std::vector<uint8_t>& input_block, 
                                     const std::vector<uint8_t>& round_key) override;

private:
    std::vector<uint8_t> applySBoxes(const std::vector<uint8_t>& input);
    uint8_t sBoxSubstitution(uint8_t sbox_num, uint8_t input);
};

class DES : public ISymmetricAlgorithm {
private:
    std::unique_ptr<FeistelNetwork> feistel_;

public:
    DES();
    void setKey(const std::vector<uint8_t>& key) override;
    std::vector<uint8_t> encrypt(const std::vector<uint8_t>& data) override;
    std::vector<uint8_t> decrypt(const std::vector<uint8_t>& data) override;
};

#endif