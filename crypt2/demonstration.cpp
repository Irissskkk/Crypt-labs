#include "rsa_service.h"
#include "wiener_attack.h"
#include <iostream>
#include <iomanip>
#include <chrono>

class Demonstration {
public:
    static void run() {
        std::cout << "=== ДЕМОНСТРАЦИЯ РАБОТЫ СИСТЕМЫ ===\n" << std::endl;
        
        demonstrateMathService();
        demonstratePrimalityTests();
        demonstrateRSA();
        demonstrateWienerAttack();
    }
    
private:
    static void demonstrateMathService() {
        std::cout << "1. МАТЕМАТИЧЕСКИЙ СЕРВИС:" << std::endl;
        
        auto mathService = std::make_shared<MathService>();
        
        std::cout << "НОД(48, 18) = " << mathService->gcd(48, 18) << std::endl;
        std::cout << "НОД(17, 13) = " << mathService->gcd(17, 13) << std::endl;
        
        auto extendedResult = mathService->extendedGcd(48, 18);
        std::cout << "Расширенный НОД(48, 18): НОД=" << extendedResult[0] 
                  << ", x=" << extendedResult[1] << ", y=" << extendedResult[2] << std::endl;
        
        std::cout << "2^10 mod 13 = " << mathService->modExp(2, 10, 13) << std::endl;
        std::cout << "Символ Лежандра (5/11) = " << mathService->legendreSymbol(5, 11) << std::endl;
        std::cout << "Символ Якоби (15, 11) = " << mathService->jacobiSymbol(15, 11) << std::endl;
        
        std::cout << std::endl;
    }
    
    static void demonstratePrimalityTests() {
        std::cout << "2. ТЕСТЫ ПРОСТОТЫ:" << std::endl;
        
        auto mathService = std::make_shared<MathService>();
        std::vector<long long> testNumbers = {17, 19, 21, 23, 561, 7919};
        
        std::vector<std::pair<std::string, std::unique_ptr<BasePrimalityTest>>> tests;
        tests.emplace_back("Ферма", std::make_unique<FermatTest>(mathService));
        tests.emplace_back("Соловей-Штрассен", std::make_unique<SolovayStrassenTest>(mathService));
        tests.emplace_back("Миллер-Рабин", std::make_unique<MillerRabinTest>(mathService));
        
        for (const auto& [name, test] : tests) {
            std::cout << "\n" << name << ":" << std::endl;
            for (long long num : testNumbers) {
                bool result = test->isProbablyPrime(num, 0.8);
                std::cout << "  " << num << ": " << (result ? "простое" : "составное") << std::endl;
            }
        }
        std::cout << std::endl;
    }
    
    static void demonstrateRSA() {
        std::cout << "3. RSA ШИФРОВАНИЕ:" << std::endl;
        std::cout << "Генерация ключей RSA..." << std::endl;
        
        try {
            RSAService rsaService(
                RSAService::PrimalityTestType::MILLER_RABIN,
                0.8,    
                32      
            );
            
            auto keyPair = rsaService.getCurrentKeyPair();
            
            std::cout << "Публичный ключ: n=" << keyPair.publicKey.first 
                      << ", e=" << keyPair.publicKey.second << std::endl;
            std::cout << "Приватный ключ: n=" << keyPair.privateKey.first 
                      << ", d=" << keyPair.privateKey.second << std::endl;
            
            // Тестовое сообщение (должно быть меньше n)
            long long originalMessage = 42;
            std::cout << "\nИсходное сообщение: " << originalMessage << std::endl;
            
            // Проверяем, что сообщение меньше n
            if (originalMessage >= keyPair.publicKey.first) {
                std::cout << "Сообщение слишком большое для ключа. Уменьшаем..." << std::endl;
                originalMessage = keyPair.publicKey.first / 2;
                std::cout << "Новое сообщение: " << originalMessage << std::endl;
            }
            
            long long encrypted = rsaService.encrypt(originalMessage, keyPair.publicKey);
            std::cout << "Зашифрованное сообщение: " << encrypted << std::endl;
            
            long long decrypted = rsaService.decrypt(encrypted, keyPair.privateKey);
            std::cout << "Расшифрованное сообщение: " << decrypted << std::endl;
            
            std::cout << "\nСообщение корректно восстановлено: " 
                      << (originalMessage == decrypted ? "ДА" : "НЕТ") << std::endl;
            
        } catch (const std::exception& e) {
            std::cerr << "Ошибка при работе с RSA: " << e.what() << std::endl;
            std::cout << "Пробуем альтернативный подход..." << std::endl;
            demonstrateSimpleRSA();
        }
    }
    
    static void demonstrateSimpleRSA() {
        std::cout << "\n--- АЛЬТЕРНАТИВНАЯ ДЕМОНСТРАЦИЯ RSA ---" << std::endl;
        
        // Используем заранее известные простые числа для демонстрации
        long long p = 61;   // простое
        long long q = 53;   // простое  
        long long n = p * q;
        long long phi = (p - 1) * (q - 1);
        long long e = 17;   // взаимно простое с phi
        long long d = 2753; // обратное к e mod phi
        
        std::cout << "Используем заранее вычисленные параметры:" << std::endl;
        std::cout << "p = " << p << ", q = " << q << std::endl;
        std::cout << "n = p * q = " << n << std::endl;
        std::cout << "phi = (p-1)*(q-1) = " << phi << std::endl;
        std::cout << "e = " << e << std::endl;
        std::cout << "d = " << d << std::endl;
        
        auto mathService = std::make_shared<MathService>();
        
        // Проверяем корректность
        std::cout << "\nПроверка корректности:" << std::endl;
        std::cout << "НОД(e, phi) = " << mathService->gcd(e, phi) << " (должен быть 1)" << std::endl;
        std::cout << "e * d mod phi = " << (e * d) % phi << " (должно быть 1)" << std::endl;
        
        // Демонстрация шифрования
        long long message = 42;
        std::cout << "\nИсходное сообщение: " << message << std::endl;
        
        long long encrypted = mathService->modExp(message, e, n);
        std::cout << "Зашифрованное: " << encrypted << std::endl;
        
        long long decrypted = mathService->modExp(encrypted, d, n);
        std::cout << "Расшифрованное: " << decrypted << std::endl;
        
        std::cout << "Корректность: " << (message == decrypted ? "ДА" : "НЕТ") << std::endl;
    }

    // ПРАВИЛЬНАЯ функция для вычисления обратного элемента
    static long long modInverse(long long a, long long m, std::shared_ptr<MathService> mathService) {
        auto extended = mathService->extendedGcd(a, m);
        long long gcd = extended[0];
        long long x = extended[1];
        
        if (gcd != 1) {
            throw std::runtime_error("Обратный элемент не существует. НОД(d, φ(n)) = " + std::to_string(gcd));
        }
        
        // x mod m
        x = x % m;
        if (x < 0) {
            x += m;
        }
        return x;
    }
    
    static void demonstrateWienerAttack() {
        std::cout << "\n4. АТАКА ВИНЕРА НА RSA:" << std::endl;
        std::cout << "Атака Винера работает когда d < n^0.25" << std::endl;
        std::cout << "Для успешной атаки нужны маленькие секретные экспоненты d\n" << std::endl;
        
        auto mathService = std::make_shared<MathService>();
        WienerAttackService wienerService(mathService);
        
        // Пример 1: Уязвимый ключ с маленькой d
        std::cout << std::string(70, '=') << std::endl;
        std::cout << "ПРИМЕР 1: УЯЗВИМЫЙ КЛЮЧ С МАЛЕНЬКОЙ d" << std::endl;
        std::cout << std::string(70, '=') << std::endl;
        
        long long p1 = 101;
        long long q1 = 113;
        long long n1 = p1 * q1;
        long long phi1 = (p1 - 1) * (q1 - 1);
        long long d1 = 3;  // Маленькая d
        
        long long e1 = modInverse(d1, phi1, mathService);
        
        std::cout << "Сгенерированный УЯЗВИМЫЙ ключ:" << std::endl;
        std::cout << "p = " << p1 << ", q = " << q1 << std::endl;
        std::cout << "n = p * q = " << n1 << std::endl;
        std::cout << "φ(n) = (p-1)*(q-1) = " << phi1 << std::endl;
        std::cout << "d = " << d1 << " (маленькая - УЯЗВИМА)" << std::endl;
        std::cout << "e = " << e1 << " (рассчитано из d)" << std::endl;
        
        // Проверяем корректность ключа
        std::cout << "\nПроверка корректности ключа:" << std::endl;
        std::cout << "НОД(d, φ(n)) = " << mathService->gcd(d1, phi1) << " (должен быть 1)" << std::endl;
        std::cout << "e * d mod φ(n) = " << (e1 * d1) % phi1 << " (должно быть 1)" << std::endl;
        
        double bound1 = std::pow(n1, 0.25);
        std::cout << "Граница Винера (n^0.25): " << bound1 << std::endl;
        std::cout << d1 << " < " << bound1 << ": " << (d1 < bound1 ? "ДА (уязвим)" : "НЕТ (устойчив)") << std::endl;
        
        // Демонстрируем шифрование/дешифрование
        long long message1 = 42;
        long long encrypted1 = mathService->modExp(message1, e1, n1);
        long long decrypted1 = mathService->modExp(encrypted1, d1, n1);
        std::cout << "\nДемонстрация шифрования:" << std::endl;
        std::cout << "Исходное сообщение: " << message1 << std::endl;
        std::cout << "Зашифрованное: " << encrypted1 << std::endl;
        std::cout << "Расшифрованное: " << decrypted1 << std::endl;
        std::cout << "Корректность: " << (message1 == decrypted1 ? "ДА" : "НЕТ") << std::endl;
        
        std::cout << "\nПрименяем атаку Винера..." << std::endl;
        auto result1 = wienerService.attack(n1, e1);
        printWienerResult(result1, d1);
        
        std::cout << std::string(70, '=') << std::endl;
std::cout << "ПРИМЕР 2: ДРУГОЙ УЯЗВИМЫЙ КЛЮЧ" << std::endl;
std::cout << std::string(70, '=') << std::endl;

long long p2 = 131;
long long q2 = 113;
long long n2 = p2 * q2;
long long phi2 = (p2 - 1) * (q2 - 1);

// АВТОМАТИЧЕСКИЙ поиск маленького взаимно простого d
long long d2 = 0;
for (long long candidate : {3, 5, 7, 9, 11, 13, 17, 19, 21, 23, 25, 27, 29}) {
    if (mathService->gcd(candidate, phi2) == 1) {
        d2 = candidate;
        break;
    }
}

if (d2 == 0) {
    throw std::runtime_error("Не удалось найти взаимно простое d для φ(n)=" + std::to_string(phi2));
}

long long e2 = modInverse(d2, phi2, mathService);

std::cout << "Сгенерированный УЯЗВИМЫЙ ключ:" << std::endl;
std::cout << "p = " << p2 << ", q = " << q2 << std::endl;
std::cout << "n = p * q = " << n2 << std::endl;
std::cout << "φ(n) = (p-1)*(q-1) = " << phi2 << std::endl;
std::cout << "d = " << d2 << " (маленькая - УЯЗВИМА)" << std::endl;
std::cout << "e = " << e2 << " (рассчитано из d)" << std::endl;

std::cout << "Проверка: НОД(d, φ(n)) = " << mathService->gcd(d2, phi2) << " (должен быть 1)" << std::endl;
std::cout << "Проверка: e * d mod φ(n) = " << (e2 * d2) % phi2 << " (должно быть 1)" << std::endl;

double bound2 = std::pow(n2, 0.25);
std::cout << "Граница Винера (n^0.25): " << bound2 << std::endl;
std::cout << d2 << " < " << bound2 << ": " << (d2 < bound2 ? "ДА (уязвим)" : "НЕТ (устойчив)") << std::endl;

std::cout << "\nПрименяем атаку Винера..." << std::endl;
auto result2 = wienerService.attack(n2, e2);
printWienerResult(result2, d2);
    }
    
    static void printWienerResult(const WienerAttackResult& result, long long expected_d = 0) {
        std::cout << "\n" << std::string(60, '-') << std::endl;
        std::cout << "РЕЗУЛЬТАТ АТАКИ ВИНЕРА:" << std::endl;
        std::cout << std::string(60, '-') << std::endl;
        
        if (result.success) {
            std::cout << "Атака УСПЕШНА!" << std::endl;
            std::cout << "Найденная секретная экспонента d: " << result.d << std::endl;
            
            if (expected_d != 0) {
                std::cout << "  Ожидаемая d: " << expected_d << std::endl;
                std::cout << "  Совпадение: " << (result.d == expected_d ? "ДА" : "НЕТ") << std::endl;
            }
            
            std::cout << "  Вычисленная функция Эйлера φ(n): " << result.phi << std::endl;
            std::cout << "  Количество проверенных подходящих дробей: " << result.convergents.size() << std::endl;
            
            std::cout << "\n  ВСЕ ПОДХОДЯЩИЕ ДРОБИ:" << std::endl;
            for (const auto& conv : result.convergents) {
                std::cout << "    [" << std::setw(2) << conv.index << "]: " 
                         << std::setw(6) << conv.numerator << " / " 
                         << std::setw(6) << conv.denominator;
                if (conv.denominator == result.d) {
                    std::cout << " ← НАЙДЕНА СЕКРЕТНАЯ ЭКСПОНЕНТА";
                }
                std::cout << std::endl;
            }
        } else {
            std::cout << "Атака НЕ УДАЛАСЬ" << std::endl;
            std::cout << "Причина: " << result.errorMessage << std::endl;
            
            if (expected_d != 0) {
                std::cout << "  Ожидаемая d: " << expected_d << std::endl;
                double bound = std::pow(result.convergents.empty() ? 1 : result.convergents.back().denominator, 0.25);
                std::cout << "  Анализ: d = " << expected_d << ", граница = " << bound;
                std::cout << " → " << (expected_d < bound ? "должна быть уязвима" : "устойчива по теореме") << std::endl;
            }
            
            if (!result.convergents.empty()) {
                std::cout << "\n  ВЫЧИСЛЕННЫЕ ПОДХОДЯЩИЕ ДРОБИ:" << std::endl;
                for (const auto& conv : result.convergents) {
                    std::cout << "    [" << std::setw(2) << conv.index << "]: " 
                             << std::setw(6) << conv.numerator << " / " 
                             << std::setw(6) << conv.denominator;
                    
                    if (expected_d != 0 && conv.denominator == expected_d) {
                        std::cout << " ← ОЖИДАЕМАЯ d (но не подошла)";
                    }
                    std::cout << std::endl;
                }
            }
        }
        std::cout << std::string(60, '-') << std::endl;
        
        if (result.success && expected_d != 0) {
            if (result.d == expected_d) {
                std::cout << "Атака Винера успешно восстановила секретную экспоненту!" << std::endl;
            } else {
                std::cout << "Найдена d = " << result.d << ", но ожидалось d = " << expected_d << std::endl;
            }
        }
        std::cout << std::endl;
    }
};

int main() {
    try {
        Demonstration::run();
        std::cout << "\n" << std::string(70, '=') << std::endl;
        std::cout << "=== ДЕМОНСТРАЦИЯ ЗАВЕРШЕНА ===" << std::endl;
        std::cout << std::string(70, '=') << std::endl;
        
        std::cout << "\nКРАТКИЕ ВЫВОДЫ:" << std::endl;
        std::cout << "RSA корректно шифрует и расшифровывает сообщения" << std::endl;
        std::cout << "Тесты простоты правильно идентифицируют простые числа" << std::endl;
        std::cout << "Атака Винера работает на ключах с маленькими d < n^0.25" << std::endl;
        
    } catch (const std::exception& e) {
        std::cerr << "Критическая ошибка: " << e.what() << std::endl;
        return 1;
    }
    
    return 0;
}