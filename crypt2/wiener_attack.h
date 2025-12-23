#ifndef WIENER_ATTACK_H
#define WIENER_ATTACK_H

#include "math_service.h"
#include <vector>
#include <utility>
#include <memory>

// Структура для хранения подходящих дробей
struct ConvergentFraction {
    long long numerator;    // Числитель
    long long denominator;  // Знаменатель
    int index;              // Индекс в цепной дроби
    
    ConvergentFraction(long long num, long long den, int idx) 
        : numerator(num), denominator(den), index(idx) {}
};

// Результат атаки Винера
struct WienerAttackResult {
    bool success;                           // Успешность атаки
    long long d;                            // Найденная секретная экспонента
    long long phi;                          // Функция Эйлера φ(n)
    std::vector<ConvergentFraction> convergents; // Подходящие дроби
    std::string errorMessage;               // Сообщение об ошибке (если есть)
    
    WienerAttackResult() : success(false), d(0), phi(0) {}
};

class IWienerAttackService {
public:
    virtual ~IWienerAttackService() = default;
    virtual WienerAttackResult attack(long long n, long long e) = 0;
};

class WienerAttackService : public IWienerAttackService {
private:
    std::shared_ptr<IMathService> mathService;
    
public:
    WienerAttackService(std::shared_ptr<IMathService> math = nullptr);
    WienerAttackResult attack(long long n, long long e) override;
    
private:
    // Вычисление цепной дроби
    std::vector<long long> computeContinuedFraction(long long a, long long b);
    
    // Вычисление подходящих дробей
    std::vector<ConvergentFraction> computeConvergents(const std::vector<long long>& coefficients);
    
    // Проверка кандидата на секретную экспоненту
    bool isValidCandidate(long long n, long long e, long long k, long long d, long long& phi);
    
    // Восстановление p и q из n и φ(n)
    bool factorizeN(long long n, long long phi, long long& p, long long& q);
};

#endif