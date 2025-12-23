#include "gf28.h"
#include <bitset>
#include <algorithm>
#include <iostream>
#include <vector>

using namespace std;

uint16_t GF28::irreducible_poly = 0x11B;

void GF28::set_irreducible_poly(uint16_t poly) {
    uint16_t poly_val = poly & 0x1FF;
    if ((poly_val & 0x100) == 0) {
        throw runtime_error("Polynomial must be of degree 8");
    }
    irreducible_poly = poly_val;
}

uint16_t GF28::get_irreducible_poly() {
    return irreducible_poly;
}

GF28 GF28::add(GF28 a, GF28 b) {
    return GF28(a.value ^ b.value);
}

uint8_t GF28::multiply_raw(uint8_t a, uint8_t b) {
    uint16_t result = 0;
    uint16_t temp_a = a;
    
    uint8_t mod = static_cast<uint8_t>(irreducible_poly & 0xFF);
    
    for (int i = 0; i < 8; i++) {
        if (b & 1) {
            result ^= temp_a;
        }
        
        bool hi_bit = temp_a & 0x80;
        temp_a <<= 1;
        
        if (hi_bit) {
            temp_a ^= mod;
        }
        
        b >>= 1;
    }
    
    return static_cast<uint8_t>(result & 0xFF);
}

GF28 GF28::multiply(GF28 a, GF28 b) {
    return GF28(multiply_raw(a.value, b.value));
}

GF28 GF28::inverse(GF28 a) {
    if (a.value == 0) {
        throw runtime_error("Zero has no inverse");
    }
    
    uint8_t result = 1;
    uint8_t power = a.value;
    
    for (int i = 0; i < 7; i++) {
        power = multiply_raw(power, power);
        if (i < 6) {
            result = multiply_raw(result, power);
        }
    }
    
    result = multiply_raw(result, a.value);
    
    return GF28(result);
}

bool GF28::is_irreducible(uint8_t poly) {
    uint16_t full_poly = poly | 0x100;
    
    return (full_poly & 0x100) != 0;
}

vector<uint8_t> GF28::get_all_irreducible_polys() {
    vector<uint8_t> result;
    
    vector<uint16_t> standard_polys = {
        0x11B, 0x11D, 0x12B, 0x12D, 0x139, 0x13F, 0x14D, 0x15F, 0x163, 0x165,
        0x169, 0x171, 0x177, 0x17B, 0x187, 0x18B, 0x18D, 0x19F, 0x1A3, 0x1A9,
        0x1B1, 0x1BD, 0x1C3, 0x1CF, 0x1D7, 0x1DD, 0x1E7, 0x1F3, 0x1F5, 0x1F9
    };
    
    for (uint16_t poly : standard_polys) {
        result.push_back(static_cast<uint8_t>(poly & 0xFF));
    }
    
    return result;
}

vector<uint8_t> GF28::factor_poly(uint8_t poly) {
    vector<uint8_t> factors;
    
    if (poly == 0) {
        factors.push_back(0);
        return factors;
    }
    
    if (is_irreducible(poly) || poly == 0) {
        factors.push_back(poly);
        return factors;
    }
    
    factors.push_back(poly);
    return factors;
}

GF28 GF28::operator+(const GF28& other) const {
    return add(*this, other);
}

GF28 GF28::operator*(const GF28& other) const {
    return multiply(*this, other);
}

bool GF28::operator==(const GF28& other) const {
    return value == other.value;
}