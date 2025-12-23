#include "primality_tests.h"
#include <cmath>
#include <stdexcept>

BasePrimalityTest::BasePrimalityTest(std::shared_ptr<IMathService> math) : mathService(math), rng(std::random_device{}()) {}

bool BasePrimalityTest::isProbablyPrime(long long n, double minProbability) {
    if (n < 2) return false;
    if (n == 2 || n == 3) return true;
    if (n % 2 == 0) return false;
    
    int requiredIterations = calculateRequiredIterations(minProbability);
    
    for (int i = 0; i < requiredIterations; ++i) {
        if (!singleIterationTest(n)) {
            return false;
        }
    }
    
    return true;
}

int BasePrimalityTest::calculateRequiredIterations(double minProbability) {
    if (minProbability < 0.5 || minProbability >= 1.0) {
        throw std::invalid_argument("Вероятность должна быть в диапазоне [0.5, 1)");
    }
    
    double errorPerIteration = 0.25;
    int k = 0;
    double currentProb = 0.0;
    
    while (currentProb < minProbability) {
        k++;
        currentProb = 1.0 - std::pow(errorPerIteration, k);
    }
    
    return k;
}

long long BasePrimalityTest::getRandomWitness(long long n) {
    std::uniform_int_distribution<long long> dist(2, n - 2);
    return dist(rng);
}

FermatTest::FermatTest(std::shared_ptr<IMathService> math) : BasePrimalityTest(math) {}

bool FermatTest::singleIterationTest(long long n) {
    long long a = getRandomWitness(n);
    return mathService->modExp(a, n - 1, n) == 1;
}

SolovayStrassenTest::SolovayStrassenTest(std::shared_ptr<IMathService> math) : BasePrimalityTest(math) {}

bool SolovayStrassenTest::singleIterationTest(long long n) {
    long long a = getRandomWitness(n);
    
    int jacobi = mathService->jacobiSymbol(a, n);
    if (jacobi == 0) return false;
    
    long long modExp = mathService->modExp(a, (n - 1) / 2, n);
    long long jacobiMod = (jacobi % n + n) % n;
    
    return modExp == jacobiMod;
}

MillerRabinTest::MillerRabinTest(std::shared_ptr<IMathService> math) : BasePrimalityTest(math) {}

bool MillerRabinTest::singleIterationTest(long long n) {
    long long d = n - 1;
    int s = 0;
    while (d % 2 == 0) {
        d /= 2;
        s++;
    }
    
    long long a = getRandomWitness(n);
    long long x = mathService->modExp(a, d, n);
    
    if (x == 1 || x == n - 1) return true;
    
    for (int i = 0; i < s - 1; ++i) {
        x = (x * x) % n;
        if (x == n - 1) return true;
        if (x == 1) return false;
    }
    
    return false;
}