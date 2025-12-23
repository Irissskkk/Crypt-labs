#ifndef RSA_SERVICE_H
#define RSA_SERVICE_H

#include "primality_tests.h"
#include <utility>
#include <memory>

struct RSAKeyPair {
    std::pair<long long, long long> publicKey;
    std::pair<long long, long long> privateKey;
    
    RSAKeyPair(long long n, long long e, long long d) 
        : publicKey(std::make_pair(n, e)), privateKey(std::make_pair(n, d)) {}
};

class IRSAGenerator {
public:
    virtual ~IRSAGenerator() = default;
    virtual RSAKeyPair generateKeyPair(int bitLength) = 0;
};

class IRSAService {
public:
    virtual ~IRSAService() = default;
    
    virtual long long encrypt(long long message, const std::pair<long long, long long>& publicKey) = 0;
    virtual long long decrypt(long long ciphertext, const std::pair<long long, long long>& privateKey) = 0;
    virtual void generateNewKeyPair() = 0;
    virtual RSAKeyPair getCurrentKeyPair() const = 0;
};

class RSAService : public IRSAService {
public:
    enum class PrimalityTestType {
        FERMAT,
        SOLOVAY_STRASSEN, 
        MILLER_RABIN
    };
    
    RSAService(PrimalityTestType testType, double minProbability, int bitLen = 512);
    
    long long encrypt(long long message, const std::pair<long long, long long>& publicKey) override;
    long long decrypt(long long ciphertext, const std::pair<long long, long long>& privateKey) override;
    void generateNewKeyPair() override;
    RSAKeyPair getCurrentKeyPair() const override;
    
private:
    class RSAGenerator : public IRSAGenerator {
        PrimalityTestType testType;
        double minProbability;
        std::shared_ptr<IMathService> mathService;
        std::unique_ptr<BasePrimalityTest> primalityTest;
        std::mt19937_64 rng;
        
    public:
        RSAGenerator(PrimalityTestType type, double probability, std::shared_ptr<IMathService> math);
        void setupPrimalityTest();
        long long generateLargePrime(int bitLength);
        bool isSmallPrime(long long n); 
        bool isSecurePrimePair(long long p, long long q);
        RSAKeyPair generateKeyPair(int bitLength) override;
    };
    
    std::shared_ptr<IMathService> mathService;
    std::unique_ptr<RSAGenerator> generator;
    int bitLength;
    RSAKeyPair currentKeyPair;
};

#endif
