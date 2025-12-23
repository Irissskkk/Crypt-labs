#ifndef LAB1TASK6_H
#define LAB1TASK6_H

#include "lab1task3.h"
#include "lab1task2.h"
#include <vector>
#include <memory>
#include <stdexcept>

class DEALFeistelFunction : public IFeistelFunction {
private:
    ByteArray desKey_;

public:
    DEALFeistelFunction(const ByteArray& desKey);
    ByteArray apply(const ByteArray& halfBlock, const ByteArray& roundKey) override;

private:
    ByteArray simpleDESEncrypt(const ByteArray& data);
};

class DEALKeySchedule : public IFeistelKeySchedule {
private:
    ByteArray desKey_;
    size_t keySize_; // 16, 24, or 32 bytes

    ByteArray generateConstant(size_t index);
    ByteArray mixKeys(const ByteArray& key1, const ByteArray& key2);
    ByteArray simpleDESEncrypt(const ByteArray& data);

public:
    DEALKeySchedule(const ByteArray& desKey, size_t keySize);
    RoundKeys generateKeys(const ByteArray& mainKey, size_t numRounds) override;
};

class DEAL : public ISymmetricAlgorithm {
private:
    std::unique_ptr<FeistelNetwork> feistelNetwork_;
    ByteArray mainKey_;
    size_t keySize_;
    size_t blockSize_;

public:
    enum class KeySize {
        DEAL128 = 16,  // 128 bits
        DEAL192 = 24,  // 192 bits  
        DEAL256 = 32   // 256 bits
    };

    DEAL(const ByteArray& key, KeySize keySize = KeySize::DEAL128);
    
    void setKey(const ByteArray& key) override;
    ByteArray encrypt(const ByteArray& data) override;
    ByteArray decrypt(const ByteArray& data) override;
    size_t blockSize() const override;

private:
    void initializeCipher();
};

// Функции тестирования
void testDEALBasic();
void testDEALWithModes();
void benchmarkDEAL();

#endif // LAB1TASK6_H