#ifndef GF28_H
#define GF28_H

#include <cstdint>
#include <vector>
#include <stdexcept>
#include <iostream>

class GF28 {
private:
    uint8_t value;
    static uint16_t irreducible_poly;  // ИЗМЕНЕНО: uint16_t вместо uint8_t
    
public:
    GF28(uint8_t val = 0) : value(val) {}
    
    // Статические методы
    static void set_irreducible_poly(uint16_t poly);
    static uint16_t get_irreducible_poly();
    
    // Основные операции
    static GF28 add(GF28 a, GF28 b);
    static GF28 multiply(GF28 a, GF28 b);
    static GF28 inverse(GF28 a);
    
    // Операции с полиномами
    static bool is_irreducible(uint8_t poly);
    static std::vector<uint8_t> get_all_irreducible_polys();
    static std::vector<uint8_t> factor_poly(uint8_t poly);
    
    // Вспомогательные
    static uint8_t multiply_raw(uint8_t a, uint8_t b);
    static uint8_t mod_poly(uint16_t poly);
    
    // Геттер
    uint8_t get_value() const { return value; }
    
    // Операторы
    GF28 operator+(const GF28& other) const;
    GF28 operator*(const GF28& other) const;
    bool operator==(const GF28& other) const;
    
    // Исключение
    class ReduciblePolyException : public std::exception {
    public:
        const char* what() const noexcept override {
            return "Attempt to use reducible polynomial as modulus";
        }
    };
};

#endif