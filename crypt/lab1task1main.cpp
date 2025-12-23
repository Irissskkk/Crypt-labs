#include <iostream>
#include <iomanip>
#include <vector>
#include "lab1task1.h"

void printBinary(const std::vector<uint8_t>& data) {
    for (uint8_t byte : data) {
        int i;
        for (i = 7; i >= 0; --i) {
            std::cout << ((byte >> i) & 1);
        }
        std::cout << " ";
    }
    std::cout << std::endl;
}

void printDecimal(const std::vector<uint8_t>& data) {
    size_t i;
    for (i = 0; i < data.size(); ++i) {
        std::cout << static_cast<int>(data[i]);
        if (i < data.size() - 1) {
            std::cout << ", ";
        }
    }
    std::cout << std::endl;
}

void printHex(const std::vector<uint8_t>& data) {
    std::cout << std::hex << std::setfill('0');
    for (uint8_t byte : data) {
        std::cout << std::setw(2) << static_cast<int>(byte) << " ";
    }
    std::cout << std::dec << std::endl;
}

int main() {
    BitPermutator permutator;
    
    std::vector<uint8_t> test_data = {0b11001100, 0b10101010}; // 204, 170
    
    std::cout << "Перестановка битов (P-блок)" << std::endl;
    std::cout << "Исходные данные:" << std::endl;
    std::cout << "Бинарные: ";
    printBinary(test_data);
    std::cout << "Десятичные: ";
    printDecimal(test_data);
    std::cout << "Шестнадцатеричные: ";
    printHex(test_data);
    
    std::vector<int> permutation_rule = {7, 6, 5, 4, 3, 2, 1, 0, 15, 14, 13, 12, 11, 10, 9, 8};
    
    bool isValid = permutator.validatePermutationRule(permutation_rule, test_data.size() * 8, true);
    std::cout << "\nПравило перестановки корректно: " << (isValid ? "Да" : "Нет") << std::endl;
    
    // Тест 1: LSB first, индексы с 0
    try {
        auto result1 = permutator.permuteBits(test_data, permutation_rule, true, true);
        std::cout << "\nПерестановка (LSB first, индексы с 0)" << std::endl;
        std::cout << "Результат (бинарный): ";
        printBinary(result1);
        std::cout << "Результат (десятичный): ";
        printDecimal(result1);
        std::cout << "Результат (hex): ";
        printHex(result1);
    } catch (const std::exception& e) {
        std::cout << "Ошибка: " << e.what() << std::endl;
    }
    
    // Тест 2: MSB first, индексы с 0
    try {
        auto result2 = permutator.permuteBits(test_data, permutation_rule, false, true);
        std::cout << "\nПерестановка (MSB first, индексы с 0)" << std::endl;
        std::cout << "Результат (бинарный): ";
        printBinary(result2);
        std::cout << "Результат (десятичный): ";
        printDecimal(result2);
        std::cout << "Результат (hex): ";
        printHex(result2);
    } catch (const std::exception& e) {
        std::cout << "Ошибка: " << e.what() << std::endl;
    }
    
    // Тест 3: LSB first, индексы с 1
    try {
        std::vector<int> permutation_rule_1based = {8, 7, 6, 5, 4, 3, 2, 1, 16, 15, 14, 13, 12, 11, 10, 9};
        auto result3 = permutator.permuteBits(test_data, permutation_rule_1based, true, false);
        std::cout << "\nПерестановка (LSB first, индексы с 1)" << std::endl;
        std::cout << "Результат (бинарный): ";
        printBinary(result3);
        std::cout << "Результат (десятичный): ";
        printDecimal(result3);
        std::cout << "Результат (hex): ";
        printHex(result3);
    } catch (const std::exception& e) {
        std::cout << "Ошибка: " << e.what() << std::endl;
    }

    std::cout << "\n Дополнительный тест " << std::endl;
    std::vector<uint8_t> custom_data = {0b11110000, 0b00001111, 0b01010101};
    std::vector<int> custom_rule = {0, 8, 1, 9, 2, 10, 3, 11, 4, 12, 5, 13, 6, 14, 7, 15};
    
    std::cout << "Исходные данные: ";
    printBinary(custom_data);
    
    try {
        auto custom_result = permutator.permuteBits(custom_data, custom_rule, true, true);
        std::cout << "После перестановки: ";
        printBinary(custom_result);
    } catch (const std::exception& e) {
        std::cout << "Ошибка: " << e.what() << std::endl;
    }
    std::cout << "\n=== ТЕСТ РАЗЛИЧИЙ LSB и MSB ===" << std::endl;
    std::vector<uint8_t> test_data2 = {0b11001100, 0b10101010};
    
    // Несимметричное правило - берем четные биты, потом нечетные
    std::vector<int> asymmetric_rule = {0,2,4,6,1,3,5,7,8,10,12,14,9,11,13,15};
    
    std::cout << "Исходные данные: ";
    printBinary(test_data2);
    
    // LSB first
    try {
        auto result_lsb = permutator.permuteBits(test_data2, asymmetric_rule, true, true);
        std::cout << "LSB first результат: ";
        printBinary(result_lsb);
    } catch (const std::exception& e) {
        std::cout << "Ошибка: " << e.what() << std::endl;
    }
    
    // MSB first
    try {
        auto result_msb = permutator.permuteBits(test_data2, asymmetric_rule, false, true);
        std::cout << "MSB first результат: ";
        printBinary(result_msb);
    } catch (const std::exception& e) {
        std::cout << "Ошибка: " << e.what() << std::endl;
    }
    return 0;

}