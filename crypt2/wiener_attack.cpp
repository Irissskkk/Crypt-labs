#include "wiener_attack.h"
#include <cmath>
#include <iostream>

WienerAttackService::WienerAttackService(std::shared_ptr<IMathService> math) 
    : mathService(math) {
    if (!mathService) {
        mathService = std::make_shared<MathService>();
    }
}

WienerAttackResult WienerAttackService::attack(long long n, long long e) {
    WienerAttackResult result;
    
    std::cout << "НАЧАЛО АТАКИ ВИНЕРА" << std::endl;
    std::cout << "n = " << n << std::endl;
    std::cout << "e = " << e << std::endl;
    
    if (n <= 0 || e <= 0) {
        result.success = false;
        result.errorMessage = "Некорректные значения n или e";
        return result;
    }
    
    // Вычисляем цепную дробь для e/n
    std::cout << "1. ВЫЧИСЛЕНИЕ ЦЕПНОЙ ДРОБИ ДЛЯ e/n" << std::endl;
    auto continuedFraction = computeContinuedFraction(e, n);
    
    std::cout << "Цепная дробь: [";
    for (size_t i = 0; i < continuedFraction.size(); ++i) {
        std::cout << continuedFraction[i];
        if (i < continuedFraction.size() - 1) std::cout << ", ";
    }
    std::cout << "]" << std::endl;
    
    // Вычисляем подходящие дроби
    std::cout << "2. ВЫЧИСЛЕНИЕ ПОДХОДЯЩИХ ДРОБЕЙ" << std::endl;
    result.convergents = computeConvergents(continuedFraction);
    
    std::cout << "Найдено " << result.convergents.size() << " подходящих дробей:" << std::endl;
    for (const auto& conv : result.convergents) {
        std::cout << "  [" << conv.index << "]: " << conv.numerator << "/" << conv.denominator;
        std::cout << " ≈ " << (double)conv.numerator / conv.denominator << std::endl;
    }
    
    std::cout << "3. ПОИСК СЕКРЕТНОЙ ЭКСПОНЕНТЫ d" << std::endl;
    
    double wiener_bound = std::pow(n, 0.25);
    std::cout << "Граница Винера: d < " << wiener_bound << std::endl;
    
    bool found = false;
    for (const auto& conv : result.convergents) {
        long long k = conv.numerator;
        long long d_candidate = conv.denominator;
        
        if (d_candidate == 0 || k == 0) continue;
        
        if (d_candidate > wiener_bound) {
            std::cout << "Пропускаем дробь " << k << "/" << d_candidate;
            std::cout << " (d > " << wiener_bound << ")" << std::endl;
            continue;
        }
        
        std::cout << "Проверка дроби " << k << "/" << d_candidate << ": ";
        
        long long phi_candidate;
        if (isValidCandidate(n, e, k, d_candidate, phi_candidate)) {
            std::cout << "УСПЕХ!" << std::endl;
            std::cout << "  Найдена секретная экспонента d = " << d_candidate << std::endl;
            std::cout << "  φ(n) = " << phi_candidate << std::endl;
            
            result.success = true;
            result.d = d_candidate;
            result.phi = phi_candidate;
            found = true;
            
            std::cout << "АТАКА УСПЕШНО ЗАВЕРШЕНА" << std::endl;
            break;
        } else {
            std::cout << "не подходит" << std::endl;
        }
    }
    
    if (!found) {
        result.success = false;
        result.errorMessage = "Секретная экспонента не найдена - ключ устойчив к атаке Винера";
        std::cout << "АТАКА НЕ УДАЛАСЬ" << std::endl;
        std::cout << result.errorMessage << std::endl;
    }
    
    return result;
}

std::vector<long long> WienerAttackService::computeContinuedFraction(long long a, long long b) {
    std::vector<long long> coefficients;
    
    while (b != 0) {
        long long quotient = a / b;
        coefficients.push_back(quotient);
        
        long long temp = b;
        b = a % b;
        a = temp;
    }
    
    return coefficients;
}

std::vector<ConvergentFraction> WienerAttackService::computeConvergents(const std::vector<long long>& coefficients) {
    std::vector<ConvergentFraction> convergents;
    
    if (coefficients.empty()) return convergents;
    
    long long h0 = 0, h1 = 1;
    long long k0 = 1, k1 = 0;
    
    for (size_t i = 0; i < coefficients.size(); ++i) {
        long long a = coefficients[i];
        
        long long h2 = a * h1 + h0;
        long long k2 = a * k1 + k0;
        
        convergents.emplace_back(h2, k2, i);
        
        h0 = h1; h1 = h2;
        k0 = k1; k1 = k2;
    }
    
    return convergents;
}

bool WienerAttackService::isValidCandidate(long long n, long long e, long long k, long long d, long long& phi) {
    if (d == 0 || k == 0) return false;
    
    // Проверяем условие: e*d ≡ 1 (mod k)
    if ((e * d) % k != 1) {
        return false;
    }
    
    // Вычисляем φ(n) = (e*d - 1) / k
    long long ed_minus_one = e * d - 1;
    if (k == 0 || ed_minus_one % k != 0) {
        return false;
    }
    
    phi = ed_minus_one / k;
    
    if (phi <= 0 || phi >= n) {
        return false;
    }
    
    long long p, q;
    if (factorizeN(n, phi, p, q)) {
        std::cout << std::endl;
        std::cout << "  Найдены множители: p = " << p << ", q = " << q << std::endl;
        std::cout << "  Проверка: p*q = " << p*q << ", n = " << n << std::endl;
        std::cout << "  Проверка: (p-1)*(q-1) = " << (p-1)*(q-1) << ", φ = " << phi << std::endl;
        return true;
    }
    
    return false;
}

bool WienerAttackService::factorizeN(long long n, long long phi, long long& p, long long& q) {
    long long b = n - phi + 1;
    long long discriminant = b * b - 4 * n;
    
    if (discriminant < 0) {
        return false;
    }
    
    long long sqrt_disc = static_cast<long long>(std::sqrt(discriminant));
    
    if (sqrt_disc * sqrt_disc != discriminant) {
        return false;
    }
    
    p = (b + sqrt_disc) / 2;
    q = (b - sqrt_disc) / 2;
    
    if (p > 0 && q > 0 && p * q == n) {
        return true;
    }
    
    long long temp = p;
    p = q;
    q = temp;
    
    if (p > 0 && q > 0 && p * q == n) {
        return true;
    }
    
    return false;
}