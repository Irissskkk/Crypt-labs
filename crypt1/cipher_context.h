#ifndef CIPHER_CONTEXT_H
#define CIPHER_CONTEXT_H

#include "interfaces.h"
#include "cipher_modes.h"
#include <memory>
#include <vector>
#include <random>

class CipherContext {
private:
    std::unique_ptr<ISymmetricAlgorithm> algorithm_;
    CipherMode mode_;
    PaddingMode padding_mode_;
    std::vector<uint8_t> iv_;
    std::vector<uint8_t> additional_params_;

public:
    CipherContext(std::unique_ptr<ISymmetricAlgorithm> algorithm,
                  CipherMode mode,
                  PaddingMode padding_mode,
                  const std::vector<uint8_t>& iv = {},
                  const std::vector<std::vector<uint8_t>>& additional_params = {});

    std::vector<uint8_t> encrypt(const std::vector<uint8_t>& data);
    std::vector<uint8_t> decrypt(const std::vector<uint8_t>& data);

private:
    std::vector<uint8_t> applyPadding(const std::vector<uint8_t>& data);
    std::vector<uint8_t> removePadding(const std::vector<uint8_t>& data);
    std::vector<uint8_t> encryptWithMode(const std::vector<uint8_t>& data);
    std::vector<uint8_t> decryptWithMode(const std::vector<uint8_t>& data);
    
    std::vector<uint8_t> encryptECB(const std::vector<uint8_t>& data);
    std::vector<uint8_t> decryptECB(const std::vector<uint8_t>& data);
    std::vector<uint8_t> encryptCBC(const std::vector<uint8_t>& data);
    std::vector<uint8_t> decryptCBC(const std::vector<uint8_t>& data);
    std::vector<uint8_t> encryptCFB(const std::vector<uint8_t>& data);
    std::vector<uint8_t> decryptCFB(const std::vector<uint8_t>& data);
    
    void xorBlocks(std::vector<uint8_t>& block1, const std::vector<uint8_t>& block2);
    std::vector<uint8_t> generateRandomBlock(size_t size);
};

#endif