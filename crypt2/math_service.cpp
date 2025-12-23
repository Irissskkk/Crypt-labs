#include "math_service.h"
#include <stdexcept>
#include <cmath>
#include <algorithm>

int MathService::legendreSymbol(long long a, long long p) {
    if (p <= 0 || p % 2 == 0) {
        throw std::invalid_argument("p должно быть нечётным простым числом");
    }
    
    a = a % p;
    if (a == 0) return 0;
    
    long long result = modExp(a, (p - 1) / 2, p);
    return (result == 1) ? 1 : -1;
}

int MathService::jacobiSymbol(long long a, long long n) {
    if (n <= 0 || n % 2 == 0) {
        throw std::invalid_argument("n должно быть нечётным положительным числом");
    }
    
    a = a % n;
    if (a == 0) return 0;
    
    int result = 1;
    
    while (a != 0) {
        while (a % 2 == 0) {
            a /= 2;
            long long mod8 = n % 8;
            if (mod8 == 3 || mod8 == 5) {
                result = -result;
            }
        }
        
        if (a % 4 == 3 && n % 4 == 3) {
            result = -result;
        }
        
        std::swap(a, n);
        a = a % n;
    }
    
    return (n == 1) ? result : 0;
}

long long MathService::gcd(long long a, long long b) {
    a = std::abs(a);
    b = std::abs(b);
    
    while (b != 0) {
        long long temp = b;
        b = a % b;
        a = temp;
    }
    return a;
}

std::vector<long long> MathService::extendedGcd(long long a, long long b) {
    if (a == 0) {
        return {b, 0, 1};
    }
    
    auto result = extendedGcd(b % a, a);
    long long gcd = result[0];
    long long x1 = result[1];
    long long y1 = result[2];
    
    long long x = y1 - (b / a) * x1;
    long long y = x1;
    
    return {gcd, x, y};
}

long long MathService::modExp(long long base, long long exponent, long long modulus) {
    if (modulus == 1) return 0;
    
    long long result = 1;
    base = base % modulus;
    
    while (exponent > 0) {
        if (exponent % 2 == 1) {
            result = (result * base) % modulus;
        }
        exponent = exponent >> 1;
        base = (base * base) % modulus;
    }
    
    return result;
}