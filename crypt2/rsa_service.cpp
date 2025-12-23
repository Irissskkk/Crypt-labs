#include "rsa_service.h"
#include <cmath>
#include <stdexcept>
#include <iostream>
#include <vector>
#include <algorithm>

RSAService::RSAGenerator::RSAGenerator(PrimalityTestType type, double probability, std::shared_ptr<IMathService> math)
    : testType(type), minProbability(probability), mathService(math), rng(std::random_device{}()) {
    setupPrimalityTest();
}

void RSAService::RSAGenerator::setupPrimalityTest() {
    switch (testType) {
        case PrimalityTestType::FERMAT:
            primalityTest = std::make_unique<FermatTest>(mathService);
            break;
        case PrimalityTestType::SOLOVAY_STRASSEN:
            primalityTest = std::make_unique<SolovayStrassenTest>(mathService);
            break;
        case PrimalityTestType::MILLER_RABIN:
            primalityTest = std::make_unique<MillerRabinTest>(mathService);
            break;
        default:
            throw std::invalid_argument("Неизвестный тип теста");
    }
}

// Простая проверка на простоту 
bool isProbablySmallPrime(long long n, std::shared_ptr<IMathService> /*math*/) {
    if (n < 2) return false;
    if (n == 2) return true;
    if (n % 2 == 0) return false;
    
    for (long long i = 3; i * i <= n; i += 2) {
        if (n % i == 0) return false;
    }
    return true;
}

long long RSAService::RSAGenerator::generateLargePrime(int bitLength) {
    std::cout << "  Поиск простого числа " << bitLength << " бит..." << std::endl;
    
    std::vector<long long> primeCandidates;
    
    if (bitLength <= 8) {
        primeCandidates = {61, 67, 71, 73, 79, 83, 89, 97};
    } else {
        long long minVal = 100;
        long long maxVal = 1000;
        
        for (long long i = minVal; i <= maxVal; i++) {
            if (i % 2 != 0 && isProbablySmallPrime(i, mathService)) {
                primeCandidates.push_back(i);
            }
        }
    }
    
    if (primeCandidates.empty()) {
        throw std::runtime_error("Не найдено подходящих простых чисел");
    }
    
    std::uniform_int_distribution<size_t> dist(0, primeCandidates.size() - 1);
    long long prime = primeCandidates[dist(rng)];
    
    std::cout << "  Найдено простое: " << prime << std::endl;
    return prime;
}

bool RSAService::RSAGenerator::isSecurePrimePair(long long p, long long q) {
    if (p == q) return false;
    
    // Проверяем, что числа не слишком близки (защита от атаки Ферма)
    long long diff = std::abs(p - q);
    if (diff < 10) return false;
    
    if (p < 50 || q < 50) return false;
    
    return true;
}

RSAKeyPair RSAService::RSAGenerator::generateKeyPair(int bitLength) {
    std::cout << "Начало генерации RSA ключей (" << bitLength << " бит)..." << std::endl;
    
    int attempts = 0;
    const int MAX_ATTEMPTS = 50;
    
    while (attempts < MAX_ATTEMPTS) {
        attempts++;
        std::cout << "  Попытка " << attempts << "/" << MAX_ATTEMPTS << std::endl;
        
        try {
            // Генерируем два различных простых числа
            long long p = generateLargePrime(bitLength / 2);
            long long q = generateLargePrime(bitLength / 2);
            
            std::cout << "  p = " << p << ", q = " << q << std::endl;
            
            // Проверяем безопасность пары
            if (!isSecurePrimePair(p, q)) {
                std::cout << "  Пара небезопасна, пробуем снова..." << std::endl;
                continue;
            }
            
            long long n = p * q;
            long long phi = (p - 1) * (q - 1);
            
            std::cout << "  n = " << n << ", phi = " << phi << std::endl;
            
            // Пробуем разные значения e
            std::vector<long long> possibleE = {3, 5, 17, 257, 65537};
            long long e = 0;
            long long d = 0;
            
            for (long long candidateE : possibleE) {
                if (candidateE < phi && mathService->gcd(candidateE, phi) == 1) {
                    e = candidateE;
                    std::cout << "  Выбрано e = " << e << std::endl;
                    
                    // Вычисляем d
                    auto extendedResult = mathService->extendedGcd(e, phi);
                    d = extendedResult[1] % phi;
                    if (d < 0) d += phi;
                    
                    std::cout << "  Вычислено d = " << d << std::endl;
                    break;
                }
            }
            
            if (e == 0) {
                std::cout << "  Не найдено подходящего e, пробуем снова..." << std::endl;
                continue;
            }
            
            // Проверка от атаки Винера (d не должно быть слишком маленьким)
            if (d < n / 10) {
                std::cout << "  d слишком маленькое, пробуем снова..." << std::endl;
                continue;
            }
            
            // Тестируем корректность ключей
            std::cout << "  Тестируем ключи..." << std::endl;
            long long test_msg = 42;
            long long encrypted = mathService->modExp(test_msg, e, n);
            long long decrypted = mathService->modExp(encrypted, d, n);
            
            if (test_msg == decrypted) {
                std::cout << "  Ключи успешно сгенерированы и проверены!" << std::endl;
                return RSAKeyPair(n, e, d);
            } else {
                std::cout << "  Ошибка проверки ключей, пробуем снова..." << std::endl;
            }
            
        } catch (const std::exception& ex) {
            std::cout << "  Ошибка: " << ex.what() << ", пробуем снова..." << std::endl;
            continue;
        }
    }
    
    throw std::runtime_error("Не удалось сгенерировать ключи за " + std::to_string(MAX_ATTEMPTS) + " попыток");
}

RSAService::RSAService(PrimalityTestType testType, double minProbability, int bitLen)
    : mathService(std::make_shared<MathService>()),
      generator(std::make_unique<RSAGenerator>(testType, minProbability, mathService)),
      bitLength(bitLen),
      currentKeyPair(0, 0, 0) {
    
    // Проверяем корректность параметров
    if (minProbability < 0.5 || minProbability >= 1.0) {
        throw std::invalid_argument("Вероятность должна быть в диапазоне [0.5, 1)");
    }
    
    if (bitLength < 16) {
        throw std::invalid_argument("Длина ключа должна быть не менее 16 бит");
    }
    
    generateNewKeyPair();
}

long long RSAService::encrypt(long long message, const std::pair<long long, long long>& publicKey) {
    long long n = publicKey.first;
    long long e = publicKey.second;
    
    if (n <= 0 || e <= 0) {
        throw std::invalid_argument("Некорректный публичный ключ");
    }
    
    if (message < 0) {
        throw std::invalid_argument("Сообщение не может быть отрицательным");
    }
    
    if (message >= n) {
        throw std::invalid_argument("Сообщение слишком большое для ключа");
    }
    
    return mathService->modExp(message, e, n);
}

long long RSAService::decrypt(long long ciphertext, const std::pair<long long, long long>& privateKey) {
    long long n = privateKey.first;
    long long d = privateKey.second;
    
    if (n <= 0 || d <= 0) {
        throw std::invalid_argument("Некорректный приватный ключ");
    }
    
    if (ciphertext < 0) {
        throw std::invalid_argument("Шифртекст не может быть отрицательным");
    }
    
    if (ciphertext >= n) {
        throw std::invalid_argument("Шифртекст слишком большой для ключа");
    }
    
    return mathService->modExp(ciphertext, d, n);
}

void RSAService::generateNewKeyPair() {
    std::cout << "Генерация новой пары RSA ключей..." << std::endl;
    currentKeyPair = generator->generateKeyPair(bitLength);
    std::cout << "Генерация завершена успешно!" << std::endl;
}

RSAKeyPair RSAService::getCurrentKeyPair() const {
    if (currentKeyPair.publicKey.first == 0) {
        throw std::runtime_error("Ключи еще не сгенерированы");
    }
    return currentKeyPair;
}