#ifndef PRIMALITY_TESTS_H
#define PRIMALITY_TESTS_H

#include "math_service.h"
#include <memory>
#include <random>

class IPrimalityTest {
public:
    virtual ~IPrimalityTest() = default;
    virtual bool isProbablyPrime(long long n, double minProbability = 0.99) = 0;
};

class BasePrimalityTest : public IPrimalityTest {
protected:
    std::shared_ptr<IMathService> mathService;
    std::mt19937_64 rng;
    
public:
    BasePrimalityTest(std::shared_ptr<IMathService> math);
    bool isProbablyPrime(long long n, double minProbability = 0.99) override;
    
protected:
    int calculateRequiredIterations(double minProbability);
    virtual bool singleIterationTest(long long n) = 0;
    long long getRandomWitness(long long n);
};

class FermatTest : public BasePrimalityTest {
public:
    FermatTest(std::shared_ptr<IMathService> math);
    
protected:
    bool singleIterationTest(long long n) override;
};

class SolovayStrassenTest : public BasePrimalityTest {
public:
    SolovayStrassenTest(std::shared_ptr<IMathService> math);
    
protected:
    bool singleIterationTest(long long n) override;
};

class MillerRabinTest : public BasePrimalityTest {
public:
    MillerRabinTest(std::shared_ptr<IMathService> math);
    
protected:
    bool singleIterationTest(long long n) override;
};

#endif