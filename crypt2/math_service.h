#ifndef MATH_SERVICE_H
#define MATH_SERVICE_H

#include <vector>

class IMathService {
public:
    virtual ~IMathService() = default;
    
    virtual int legendreSymbol(long long a, long long p) = 0;
    virtual int jacobiSymbol(long long a, long long n) = 0;
    virtual long long gcd(long long a, long long b) = 0;
    virtual std::vector<long long> extendedGcd(long long a, long long b) = 0;
    virtual long long modExp(long long base, long long exponent, long long modulus) = 0;
};

class MathService : public IMathService {
public:
    int legendreSymbol(long long a, long long p) override;
    int jacobiSymbol(long long a, long long n) override;
    long long gcd(long long a, long long b) override;
    std::vector<long long> extendedGcd(long long a, long long b) override;
    long long modExp(long long base, long long exponent, long long modulus) override;
};

#endif