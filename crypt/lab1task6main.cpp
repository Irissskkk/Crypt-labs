#include "lab1task6.h"
#include <iostream>

int main() {
    std::cout << "LAB 1 TASK 6 - DEAL CIPHER IMPLEMENTATION" << std::endl;
    std::cout << "==========================================" << std::endl;
    
    try {
        // Базовые тесты DEAL
        testDEALBasic();
        
        // Тесты DEAL с различными режимами шифрования
        testDEALWithModes();
        
        // Бенчмарк производительности
        benchmarkDEAL();
        
        std::cout << "\n==========================================" << std::endl;
        std::cout << "ALL TESTS COMPLETED SUCCESSFULLY!" << std::endl;
        
    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << std::endl;
        return 1;
    }
    
    return 0;
}