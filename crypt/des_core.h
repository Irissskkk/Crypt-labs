#ifndef DES_CORE_H
#define DES_CORE_H

#include "interfaces.h"
#include <array>

class DESKeyGenerator : public IKeyGenerator {
public:
    ByteArray generateKey() override;
    bool validateKey(const ByteArray& key) override;
};

class DESCipher : public IBlockCipher {
private:
    ByteArray key_;
    
    // DES tables
    static const std::array<int, 64> IP;
    static const std::array<int, 64> FP;
    static const std::array<int, 56> PC1;
    static const std::array<int, 48> PC2;
    static const std::array<int, 32> P;
    static const std::array<std::array<int, 64>, 8> S_BOXES;
    static const std::array<int, 16> SHIFT_SCHEDULE;
    
    void generateRoundKeys(std::vector<ByteArray>& roundKeys);
    ByteArray permute(const ByteArray& input, const std::array<int, 64>& table);
    ByteArray permute(const ByteArray& input, const std::array<int, 56>& table);
    ByteArray permute(const ByteArray& input, const std::array<int, 48>& table);
    ByteArray permute(const ByteArray& input, const std::array<int, 32>& table);
    ByteArray feistelFunction(const ByteArray& right, const ByteArray& roundKey);
    
public:
    DESCipher(const ByteArray& key);
    ByteArray encryptBlock(const ByteArray& block) override;
    ByteArray decryptBlock(const ByteArray& block) override;
    size_t blockSize() const override { return 8; }
    
    void setKey(const ByteArray& key) { key_ = key; }
    bool validateKey(const ByteArray& key) { return key.size() == 8; } 
};

#endif