#include <iostream>
#include <vector>
#include <cstdint>
#include <string>
#include <stdexcept>
#include <algorithm>
#include <memory>
#include <cstring>
#include <random>
#include <iomanip>
#include <limits>
#include <sstream>

namespace Twofish {

// Типы данных
using Byte = uint8_t;
using Word = uint32_t;
using Block = std::vector<Byte>;

// Перечисление неприводимых полиномов
enum class Polynomial {
    GF_256 = 0x011D,  // x^8 + x^4 + x^3 + x^2 + 1
    GF_283 = 0x011B,  // x^8 + x^4 + x^3 + x + 1
    GF_299 = 0x012D,  // x^8 + x^5 + x^3 + x^2 + 1
    GF_301 = 0x012F   // x^8 + x^5 + x^3 + x + 1
};

// Перечисление режимов шифрования
enum class CipherMode {
    ECB,
    CBC,
    PCBC,
    CFB,
    OFB,
    CTR,
    RANDOM_DELTA
};

// Перечисление режимов набивки
enum class PaddingMode {
    ZEROS,
    ANSI_X9_23,
    PKCS7,
    ISO_10126
};

// Класс для работы с полем Галуа
class GaloisField {
private:
    uint16_t polynomial_;
    
public:
    explicit GaloisField(Polynomial poly) {
        polynomial_ = static_cast<uint16_t>(poly);
    }
    
    Byte multiply(Byte a, Byte b) const {
        if (a == 0 || b == 0) return 0;
        
        // Используем таблицы логарифмов для ускорения
        static const Byte log_table[256] = {
            0x00, 0x00, 0x19, 0x01, 0x32, 0x02, 0x1a, 0xc6, 0x4b, 0xc7, 0x1b, 0x68, 0x33, 0xee, 0xdf, 0x03,
            0x64, 0x04, 0xe0, 0x0e, 0x34, 0x8d, 0x81, 0xef, 0x4c, 0x71, 0x08, 0xc8, 0xf8, 0x69, 0x1c, 0xc1,
            0x7d, 0xc2, 0x1d, 0xb5, 0xf9, 0xb9, 0x27, 0x6a, 0x4d, 0xe4, 0xa6, 0x72, 0x9a, 0xc9, 0x09, 0x78,
            0x65, 0x2f, 0x8a, 0x05, 0x21, 0x0f, 0xe1, 0x24, 0x12, 0xf0, 0x82, 0x45, 0x35, 0x93, 0xda, 0x8e,
            0x96, 0x8f, 0xdb, 0xbd, 0x36, 0xd0, 0xce, 0x94, 0x13, 0x5c, 0xd2, 0xf1, 0x40, 0x46, 0x83, 0x38,
            0x66, 0xdd, 0xfd, 0x30, 0xbf, 0x06, 0x8b, 0x62, 0xb3, 0x25, 0xe2, 0x98, 0x22, 0x88, 0x91, 0x10,
            0x7e, 0x6e, 0x48, 0xc3, 0xa3, 0xb6, 0x1e, 0x42, 0x3a, 0x6b, 0x28, 0x54, 0xfa, 0x85, 0x3d, 0xba,
            0x2b, 0x79, 0x0a, 0x15, 0x9b, 0x9f, 0x5e, 0xca, 0x4e, 0xd4, 0xac, 0xe5, 0xf3, 0x73, 0xa7, 0x57,
            0xaf, 0x58, 0xa8, 0x50, 0xf4, 0xea, 0xd6, 0x74, 0x4f, 0xae, 0xe9, 0xd5, 0xe7, 0xe6, 0xad, 0xe8,
            0x2c, 0xd7, 0x75, 0x7a, 0xeb, 0x16, 0x0b, 0xf5, 0x59, 0xcb, 0x5f, 0xb0, 0x9c, 0xa9, 0x51, 0xa0,
            0x7f, 0x0c, 0xf6, 0x6f, 0x17, 0xc4, 0x49, 0xec, 0xd8, 0x43, 0x1f, 0x2d, 0xa4, 0x76, 0x7b, 0xb7,
            0xcc, 0xbb, 0x3e, 0x5a, 0xfb, 0x60, 0xb1, 0x86, 0x3b, 0x52, 0xa1, 0x6c, 0xaa, 0x55, 0x29, 0x9d,
            0x97, 0xb2, 0x87, 0x90, 0x61, 0xbe, 0xdc, 0xfc, 0xbc, 0x95, 0xcf, 0xcd, 0x37, 0x3f, 0x5b, 0xd1,
            0x53, 0x39, 0x84, 0x3c, 0x41, 0xa2, 0x6d, 0x47, 0x14, 0x2a, 0x9e, 0x5d, 0x56, 0xf2, 0xd3, 0xab,
            0x44, 0x11, 0x92, 0xd9, 0x23, 0x20, 0x2e, 0x89, 0xb4, 0x7c, 0xb8, 0x26, 0x77, 0x99, 0xe3, 0xa5,
            0x67, 0x4a, 0xed, 0xde, 0xc5, 0x31, 0xfe, 0x18, 0x0d, 0x63, 0x8c, 0x80, 0xc0, 0xf7, 0x70, 0x07
        };
        
        static const Byte antilog_table[256] = {
            0x01, 0x03, 0x05, 0x0f, 0x11, 0x33, 0x55, 0xff, 0x1a, 0x2e, 0x72, 0x96, 0xa1, 0xf8, 0x13, 0x35,
            0x5f, 0xe1, 0x38, 0x48, 0xd8, 0x73, 0x95, 0xa4, 0xf7, 0x02, 0x06, 0x0a, 0x1e, 0x22, 0x66, 0xaa,
            0xe5, 0x34, 0x5c, 0xe4, 0x37, 0x59, 0xeb, 0x26, 0x6a, 0xbe, 0xd9, 0x70, 0x90, 0xab, 0xe6, 0x31,
            0x53, 0xf5, 0x04, 0x0c, 0x14, 0x3c, 0x44, 0xcc, 0x4f, 0xd1, 0x68, 0xb8, 0xd3, 0x6e, 0xb2, 0xcd,
            0x4c, 0xd4, 0x67, 0xa9, 0xe0, 0x3b, 0x4d, 0xd7, 0x62, 0xa6, 0xf1, 0x08, 0x18, 0x28, 0x78, 0x88,
            0x83, 0x9e, 0xb9, 0xd0, 0x6b, 0xbd, 0xdc, 0x7f, 0x81, 0x98, 0xb3, 0xce, 0x49, 0xdb, 0x76, 0x9a,
            0xb5, 0xc4, 0x57, 0xf9, 0x10, 0x30, 0x50, 0xf0, 0x0b, 0x1d, 0x27, 0x69, 0xbb, 0xd6, 0x61, 0xa3,
            0xfe, 0x19, 0x2b, 0x7d, 0x87, 0x92, 0xad, 0xec, 0x2f, 0x71, 0x93, 0xae, 0xe9, 0x20, 0x60, 0xa0,
            0xfb, 0x16, 0x3a, 0x4e, 0xd2, 0x6d, 0xb7, 0xc2, 0x5d, 0xe7, 0x32, 0x56, 0xfa, 0x15, 0x3f, 0x41,
            0xc3, 0x5e, 0xe2, 0x3d, 0x47, 0xc9, 0x40, 0xc0, 0x5b, 0xed, 0x2c, 0x74, 0x9c, 0xbf, 0xda, 0x75,
            0x9f, 0xba, 0xd5, 0x64, 0xac, 0xef, 0x2a, 0x7e, 0x82, 0x9d, 0xbc, 0xdf, 0x7a, 0x8e, 0x89, 0x80,
            0x9b, 0xb6, 0xc1, 0x58, 0xe8, 0x23, 0x65, 0xaf, 0xea, 0x25, 0x6f, 0xb1, 0xc8, 0x43, 0xc5, 0x54,
            0xfc, 0x1f, 0x21, 0x63, 0xa5, 0xf4, 0x07, 0x09, 0x1b, 0x2d, 0x77, 0x99, 0xb0, 0xcb, 0x46, 0xca,
            0x45, 0xcf, 0x4a, 0xde, 0x79, 0x8b, 0x86, 0x91, 0xa8, 0xe3, 0x3e, 0x42, 0xc6, 0x51, 0xf3, 0x0e,
            0x12, 0x36, 0x5a, 0xee, 0x29, 0x7b, 0x8d, 0x8c, 0x8f, 0x8a, 0x85, 0x94, 0xa7, 0xf2, 0x0d, 0x17,
            0x39, 0x4b, 0xdd, 0x7c, 0x84, 0x97, 0xa2, 0xfd, 0x1c, 0x24, 0x6c, 0xb4, 0xc7, 0x52, 0xf6, 0x01
        };
        
        uint16_t log_a = log_table[a];
        uint16_t log_b = log_table[b];
        uint16_t log_result = (log_a + log_b) % 255;
        return antilog_table[log_result];
    }
};

// Класс реализации Twofish
class TwofishCipher {
private:
    static const size_t BLOCK_SIZE = 16; // 128 бит
    static const size_t ROUNDS = 16;
    
    GaloisField gf_;
    std::vector<Word> key_;
    std::vector<Word> s_box_;
    std::vector<Word> subkeys_;
    
    // Q-таблицы
    Byte q0(Byte x) const {
        static const Byte t0[256] = {
            0xa9, 0x67, 0xb3, 0xe8, 0x04, 0xfd, 0xa3, 0x76, 0x9a, 0x92, 0x80, 0x78, 0xe4, 0xdd, 0xd1, 0x38,
            0x0d, 0xc6, 0x35, 0x98, 0x18, 0xf7, 0xec, 0x6c, 0x43, 0x75, 0x37, 0x26, 0xfa, 0x13, 0x94, 0x48,
            0xf2, 0xd0, 0x8b, 0x30, 0x84, 0x54, 0xdf, 0x23, 0x19, 0x5b, 0x3d, 0x59, 0xf3, 0xae, 0xa2, 0x82,
            0x63, 0x01, 0x83, 0x2e, 0xd9, 0x51, 0x9b, 0x7c, 0xa6, 0xeb, 0xa5, 0xbe, 0x16, 0x0c, 0xe3, 0x61,
            0xc0, 0x8c, 0x3a, 0xf5, 0x73, 0x2c, 0x25, 0x0b, 0xbb, 0x4e, 0x89, 0x6b, 0x53, 0x6a, 0xb4, 0xf1,
            0xe1, 0xe6, 0xbd, 0x45, 0xe2, 0xf4, 0xb6, 0x66, 0xcc, 0x95, 0x03, 0x56, 0xd4, 0x1c, 0x1e, 0xd7,
            0xfb, 0xc3, 0x8e, 0xb5, 0xe9, 0xcf, 0xbf, 0xba, 0xea, 0x77, 0x39, 0xaf, 0x33, 0xc9, 0x62, 0x71,
            0x81, 0x79, 0x09, 0xad, 0x24, 0xcd, 0xf9, 0xd8, 0xe5, 0xc5, 0xb9, 0x4d, 0x44, 0x08, 0x86, 0xe7,
            0xa1, 0x1d, 0xaa, 0xed, 0x06, 0x70, 0xb2, 0xd2, 0x41, 0x7b, 0xa0, 0x11, 0x31, 0xc2, 0x27, 0x90,
            0x20, 0xf6, 0x60, 0xff, 0x96, 0x5c, 0xb1, 0xab, 0x9e, 0x9c, 0x52, 0x1b, 0x5f, 0x93, 0x0a, 0xef,
            0x91, 0x85, 0x49, 0xee, 0x2d, 0x4f, 0x8f, 0x3b, 0x47, 0x87, 0x6d, 0x46, 0xd6, 0x3e, 0x69, 0x64,
            0x2a, 0xce, 0xcb, 0x2f, 0xfc, 0x97, 0x05, 0x7a, 0xac, 0x7f, 0xd5, 0x1a, 0x4b, 0x0e, 0xa7, 0x5a,
            0x28, 0x14, 0x3f, 0x29, 0x88, 0x3c, 0x4c, 0x02, 0xb8, 0xda, 0xb0, 0x17, 0x55, 0x1f, 0x8a, 0x7d,
            0x57, 0xc7, 0x8d, 0x74, 0xb7, 0xc4, 0x9f, 0x72, 0x7e, 0x15, 0x22, 0x12, 0x58, 0x07, 0x99, 0x34,
            0x6e, 0x50, 0xde, 0x68, 0x65, 0xbc, 0xdb, 0xf8, 0xc8, 0xa8, 0x2b, 0x40, 0xdc, 0xfe, 0x32, 0xa4,
            0xca, 0x10, 0x21, 0xf0, 0xd3, 0x5d, 0x0f, 0x00, 0x6f, 0x9d, 0x36, 0x42, 0x4a, 0x5e, 0xc1, 0xe0
        };
        return t0[x];
    }
    
    Byte q1(Byte x) const {
        static const Byte t1[256] = {
            0x75, 0xf3, 0xc6, 0xf4, 0xdb, 0x7b, 0xfb, 0xc8, 0x4a, 0xd3, 0xe6, 0x6b, 0x45, 0x7d, 0xe8, 0x4b,
            0xd6, 0x32, 0xd8, 0xfd, 0x37, 0x71, 0xf1, 0xe1, 0x30, 0x0f, 0xf8, 0x1b, 0x87, 0xfa, 0x06, 0x3f,
            0x5e, 0xba, 0xae, 0x5b, 0x8a, 0x00, 0xbc, 0x9d, 0x6d, 0xc1, 0xb1, 0x0e, 0x80, 0x5d, 0xd2, 0xd5,
            0xa0, 0x84, 0x07, 0x14, 0xb5, 0x90, 0x2c, 0xa3, 0xb2, 0x73, 0x4c, 0x54, 0x92, 0x74, 0x36, 0x51,
            0x38, 0xb0, 0xbd, 0x5a, 0xfc, 0x60, 0x62, 0x96, 0x6c, 0x42, 0xf7, 0x10, 0x7c, 0x28, 0x27, 0x8c,
            0x13, 0x95, 0x9c, 0xc7, 0x24, 0x46, 0x3b, 0x70, 0xca, 0xe3, 0x85, 0xcb, 0x11, 0xd0, 0x93, 0xb8,
            0xa6, 0x83, 0x20, 0xff, 0x9f, 0x77, 0xc3, 0xcc, 0x03, 0x6f, 0x08, 0xbf, 0x40, 0xe7, 0x2b, 0xe2,
            0x79, 0x0c, 0xaa, 0x82, 0x41, 0x3a, 0xea, 0xb9, 0xe4, 0x9a, 0xa4, 0x97, 0x7e, 0xda, 0x7a, 0x17,
            0x66, 0x94, 0xa1, 0x1d, 0x3d, 0xf0, 0xde, 0xb3, 0x0b, 0x72, 0xa7, 0x1c, 0xef, 0xd1, 0x53, 0x3e,
            0x8f, 0x33, 0x26, 0x5f, 0xec, 0x76, 0x2a, 0x49, 0x81, 0x88, 0xee, 0x21, 0xc4, 0x1a, 0xeb, 0xd9,
            0xc5, 0x39, 0x99, 0xcd, 0xad, 0x31, 0x8b, 0x01, 0x18, 0x23, 0xdd, 0x1f, 0x4e, 0x2d, 0xf9, 0x48,
            0x4f, 0xf2, 0x65, 0x8e, 0x78, 0x5c, 0x58, 0x19, 0x8d, 0xe5, 0x98, 0x57, 0x67, 0x7f, 0x05, 0x64,
            0xaf, 0x63, 0xb6, 0xfe, 0xf5, 0xb7, 0x3c, 0xa5, 0xce, 0xe9, 0x68, 0x44, 0xe0, 0x4d, 0x43, 0x69,
            0x29, 0x2e, 0xac, 0x15, 0x59, 0xa8, 0x0a, 0x9e, 0x6e, 0x47, 0xdf, 0x34, 0x35, 0x6a, 0xcf, 0xdc,
            0x22, 0xc9, 0xc0, 0x9b, 0x89, 0xd4, 0xed, 0xab, 0x12, 0xa2, 0x0d, 0x52, 0xbb, 0x02, 0x2f, 0xa9,
            0xd7, 0x61, 0x1e, 0xb4, 0x50, 0x04, 0xf6, 0xc2, 0x16, 0x25, 0x86, 0x56, 0x55, 0x09, 0xbe, 0x91
        };
        return t1[x];
    }
    
    Word rotl(Word x, int n) const {
        return (x << n) | (x >> (32 - n));
    }
    
    Word rotr(Word x, int n) const {
        return (x >> n) | (x << (32 - n));
    }
    
    Byte h_fun(Byte x, const std::vector<Byte>& l) const {
        if (l.empty()) return x;
        
        Byte y = x;
        for (size_t i = 0; i < l.size(); ++i) {
            y = gf_.multiply(y, l[i]);
        }
        return y;
    }
    
    Word g_func(Word x) const {
        Byte b0 = static_cast<Byte>(x >> 24);
        Byte b1 = static_cast<Byte>(x >> 16);
        Byte b2 = static_cast<Byte>(x >> 8);
        Byte b3 = static_cast<Byte>(x);
        
        // Получаем байты ключа для h_fun
        std::vector<Byte> key_bytes0 = {
            static_cast<Byte>(key_[0] >> 24), static_cast<Byte>(key_[1] >> 24)
        };
        std::vector<Byte> key_bytes1 = {
            static_cast<Byte>(key_[0] >> 16), static_cast<Byte>(key_[1] >> 16)
        };
        std::vector<Byte> key_bytes2 = {
            static_cast<Byte>(key_[0] >> 8), static_cast<Byte>(key_[1] >> 8)
        };
        std::vector<Byte> key_bytes3 = {
            static_cast<Byte>(key_[0]), static_cast<Byte>(key_[1])
        };
        
        Byte y0 = q1(q0(q0(b0) ^ h_fun(b1, key_bytes0)) ^ h_fun(b2, key_bytes0));
        Byte y1 = q0(q0(q1(b1) ^ h_fun(b2, key_bytes1)) ^ h_fun(b3, key_bytes1));
        Byte y2 = q1(q1(q0(b2) ^ h_fun(b3, key_bytes2)) ^ h_fun(b0, key_bytes2));
        Byte y3 = q0(q1(q1(b3) ^ h_fun(b0, key_bytes3)) ^ h_fun(b1, key_bytes3));
        
        return (static_cast<Word>(y0) << 24) | (static_cast<Word>(y1) << 16) | 
               (static_cast<Word>(y2) << 8) | static_cast<Word>(y3);
    }
    
public:
    TwofishCipher(const std::vector<Byte>& key, Polynomial poly = Polynomial::GF_256) 
        : gf_(poly) {
        set_key(key);
    }
    
    void set_key(const std::vector<Byte>& key) {
        size_t key_len = key.size();
        if (key_len != 16 && key_len != 24 && key_len != 32) {
            throw std::invalid_argument("Key size must be 128, 192, or 256 bits");
        }
        
        // Расширяем ключ до 256 бит (8 слов)
        key_.resize(8, 0);
        size_t key_words = key_len / 4;
        for (size_t i = 0; i < key_words; ++i) {
            key_[i] = (static_cast<Word>(key[i*4]) << 24) |
                      (static_cast<Word>(key[i*4+1]) << 16) |
                      (static_cast<Word>(key[i*4+2]) << 8) |
                      static_cast<Word>(key[i*4+3]);
        }
        
        generate_s_box();
        generate_subkeys();
    }
    
    size_t get_block_size() const { return BLOCK_SIZE; }
    
private:
    void generate_s_box() {
        s_box_.resize(4, 0);
        
        for (int i = 0; i < 4; ++i) {
            Word k = key_[i * 2 + 1];
            for (int j = 0; j < 4; ++j) {
                Byte b = static_cast<Byte>(k >> (j * 8));
                Byte s = (i % 2 == 0) ? q1(b) : q0(b);
                s_box_[i] |= static_cast<Word>(s) << (j * 8);
            }
        }
    }
    
    void generate_subkeys() {
        subkeys_.resize(40);
        
        for (int i = 0; i < 20; ++i) {
            Word A = h_func(2 * i);
            Word B = rotl(h_func(2 * i + 1), 8);
            subkeys_[2 * i] = A + B;
            subkeys_[2 * i + 1] = rotl(A + 2 * B, 9);
        }
    }
    
    Word h_func(int k) const {
        std::vector<Byte> x(4);
        x[0] = static_cast<Byte>(k);
        x[1] = static_cast<Byte>(k >> 8);
        x[2] = static_cast<Byte>(k >> 16);
        x[3] = static_cast<Byte>(k >> 24);
        
        std::vector<Byte> key_bytes0 = {
            static_cast<Byte>(key_[0] >> 24), static_cast<Byte>(key_[1] >> 24)
        };
        std::vector<Byte> key_bytes1 = {
            static_cast<Byte>(key_[0] >> 16), static_cast<Byte>(key_[1] >> 16)
        };
        std::vector<Byte> key_bytes2 = {
            static_cast<Byte>(key_[0] >> 8), static_cast<Byte>(key_[1] >> 8)
        };
        std::vector<Byte> key_bytes3 = {
            static_cast<Byte>(key_[0]), static_cast<Byte>(key_[1])
        };
        
        Byte y0 = q1(q0(q0(x[0]) ^ h_fun(x[1], key_bytes0)) ^ h_fun(x[2], key_bytes0));
        Byte y1 = q0(q0(q1(x[1]) ^ h_fun(x[2], key_bytes1)) ^ h_fun(x[3], key_bytes1));
        Byte y2 = q1(q1(q0(x[2]) ^ h_fun(x[3], key_bytes2)) ^ h_fun(x[0], key_bytes2));
        Byte y3 = q0(q1(q1(x[3]) ^ h_fun(x[0], key_bytes3)) ^ h_fun(x[1], key_bytes3));
        
        return (static_cast<Word>(y0) << 24) | (static_cast<Word>(y1) << 16) | 
               (static_cast<Word>(y2) << 8) | static_cast<Word>(y3);
    }
    
public:
    Block encrypt_block(const Block& plaintext) const {
        if (plaintext.size() != BLOCK_SIZE) {
            throw std::invalid_argument("Block size must be 16 bytes");
        }
        
        Word R0, R1, R2, R3;
        
        // Входное преобразование
        R0 = (static_cast<Word>(plaintext[0]) << 24) | (static_cast<Word>(plaintext[1]) << 16) |
             (static_cast<Word>(plaintext[2]) << 8) | static_cast<Word>(plaintext[3]);
        R1 = (static_cast<Word>(plaintext[4]) << 24) | (static_cast<Word>(plaintext[5]) << 16) |
             (static_cast<Word>(plaintext[6]) << 8) | static_cast<Word>(plaintext[7]);
        R2 = (static_cast<Word>(plaintext[8]) << 24) | (static_cast<Word>(plaintext[9]) << 16) |
             (static_cast<Word>(plaintext[10]) << 8) | static_cast<Word>(plaintext[11]);
        R3 = (static_cast<Word>(plaintext[12]) << 24) | (static_cast<Word>(plaintext[13]) << 16) |
             (static_cast<Word>(plaintext[14]) << 8) | static_cast<Word>(plaintext[15]);
        
        // Whitening
        R0 ^= subkeys_[0];
        R1 ^= subkeys_[1];
        R2 ^= subkeys_[2];
        R3 ^= subkeys_[3];
        
        // 16 раундов
        for (int round = 0; round < ROUNDS; ++round) {
            Word T0 = g_func(R0);
            Word T1 = g_func(rotl(R1, 8));
            
            Word F0 = T0 + T1 + subkeys_[2 * round + 8];
            Word F1 = T0 + 2 * T1 + subkeys_[2 * round + 9];
            
            R2 = rotr(R2 ^ F0, 1);
            R3 = rotl(R3, 1) ^ F1;
            
            // Swap для следующего раунда
            if (round < ROUNDS - 1) {
                std::swap(R0, R2);
                std::swap(R1, R3);
            }
        }
        
        // Output whitening
        R2 ^= subkeys_[4];
        R3 ^= subkeys_[5];
        R0 ^= subkeys_[6];
        R1 ^= subkeys_[7];
        
        Block ciphertext(BLOCK_SIZE);
        ciphertext[0] = static_cast<Byte>(R2 >> 24);
        ciphertext[1] = static_cast<Byte>(R2 >> 16);
        ciphertext[2] = static_cast<Byte>(R2 >> 8);
        ciphertext[3] = static_cast<Byte>(R2);
        
        ciphertext[4] = static_cast<Byte>(R3 >> 24);
        ciphertext[5] = static_cast<Byte>(R3 >> 16);
        ciphertext[6] = static_cast<Byte>(R3 >> 8);
        ciphertext[7] = static_cast<Byte>(R3);
        
        ciphertext[8] = static_cast<Byte>(R0 >> 24);
        ciphertext[9] = static_cast<Byte>(R0 >> 16);
        ciphertext[10] = static_cast<Byte>(R0 >> 8);
        ciphertext[11] = static_cast<Byte>(R0);
        
        ciphertext[12] = static_cast<Byte>(R1 >> 24);
        ciphertext[13] = static_cast<Byte>(R1 >> 16);
        ciphertext[14] = static_cast<Byte>(R1 >> 8);
        ciphertext[15] = static_cast<Byte>(R1);
        
        return ciphertext;
    }
    
    Block decrypt_block(const Block& ciphertext) const {
        if (ciphertext.size() != BLOCK_SIZE) {
            throw std::invalid_argument("Block size must be 16 bytes");
        }
        
        Word R0, R1, R2, R3;
        
        // Входное преобразование (обратный порядок из-за последнего swap)
        R2 = (static_cast<Word>(ciphertext[0]) << 24) | (static_cast<Word>(ciphertext[1]) << 16) |
             (static_cast<Word>(ciphertext[2]) << 8) | static_cast<Word>(ciphertext[3]);
        R3 = (static_cast<Word>(ciphertext[4]) << 24) | (static_cast<Word>(ciphertext[5]) << 16) |
             (static_cast<Word>(ciphertext[6]) << 8) | static_cast<Word>(ciphertext[7]);
        R0 = (static_cast<Word>(ciphertext[8]) << 24) | (static_cast<Word>(ciphertext[9]) << 16) |
             (static_cast<Word>(ciphertext[10]) << 8) | static_cast<Word>(ciphertext[11]);
        R1 = (static_cast<Word>(ciphertext[12]) << 24) | (static_cast<Word>(ciphertext[13]) << 16) |
             (static_cast<Word>(ciphertext[14]) << 8) | static_cast<Word>(ciphertext[15]);
        
        // Whitening (обратный порядок)
        R2 ^= subkeys_[4];
        R3 ^= subkeys_[5];
        R0 ^= subkeys_[6];
        R1 ^= subkeys_[7];
        
        // 16 раундов в обратном порядке
        for (int round = ROUNDS - 1; round >= 0; --round) {
            // Swap для правильного порядка (кроме первого раунда)
            if (round < ROUNDS - 1) {
                std::swap(R0, R2);
                std::swap(R1, R3);
            }
            
            Word T0 = g_func(R0);
            Word T1 = g_func(rotl(R1, 8));
            
            Word F0 = T0 + T1 + subkeys_[2 * round + 8];
            Word F1 = T0 + 2 * T1 + subkeys_[2 * round + 9];
            
            R2 = rotl(R2, 1) ^ F0;
            R3 = rotr(R3 ^ F1, 1);
        }
        
        // Output whitening
        R0 ^= subkeys_[0];
        R1 ^= subkeys_[1];
        R2 ^= subkeys_[2];
        R3 ^= subkeys_[3];
        
        Block plaintext(BLOCK_SIZE);
        plaintext[0] = static_cast<Byte>(R0 >> 24);
        plaintext[1] = static_cast<Byte>(R0 >> 16);
        plaintext[2] = static_cast<Byte>(R0 >> 8);
        plaintext[3] = static_cast<Byte>(R0);
        
        plaintext[4] = static_cast<Byte>(R1 >> 24);
        plaintext[5] = static_cast<Byte>(R1 >> 16);
        plaintext[6] = static_cast<Byte>(R1 >> 8);
        plaintext[7] = static_cast<Byte>(R1);
        
        plaintext[8] = static_cast<Byte>(R2 >> 24);
        plaintext[9] = static_cast<Byte>(R2 >> 16);
        plaintext[10] = static_cast<Byte>(R2 >> 8);
        plaintext[11] = static_cast<Byte>(R2);
        
        plaintext[12] = static_cast<Byte>(R3 >> 24);
        plaintext[13] = static_cast<Byte>(R3 >> 16);
        plaintext[14] = static_cast<Byte>(R3 >> 8);
        plaintext[15] = static_cast<Byte>(R3);
        
        return plaintext;
    }
};

// Утилиты для работы с набивкой
class PaddingUtils {
public:
    static Block apply_padding(const Block& data, size_t block_size, PaddingMode mode) {
        switch (mode) {
            case PaddingMode::ZEROS:
                return zeros_padding(data, block_size);
            case PaddingMode::ANSI_X9_23:
                return ansi_x9_23_padding(data, block_size);
            case PaddingMode::PKCS7:
                return pkcs7_padding(data, block_size);
            case PaddingMode::ISO_10126:
                return iso_10126_padding(data, block_size);
            default:
                throw std::invalid_argument("Unsupported padding mode");
        }
    }
    
    static Block remove_padding(const Block& data, PaddingMode mode) {
        switch (mode) {
            case PaddingMode::ZEROS:
                return zeros_unpadding(data);
            case PaddingMode::ANSI_X9_23:
                return ansi_x9_23_unpadding(data);
            case PaddingMode::PKCS7:
                return pkcs7_unpadding(data);
            case PaddingMode::ISO_10126:
                return iso_10126_unpadding(data);
            default:
                throw std::invalid_argument("Unsupported padding mode");
        }
    }
    
    static std::string padding_mode_to_string(PaddingMode mode) {
        switch (mode) {
            case PaddingMode::ZEROS: return "Zeros Padding";
            case PaddingMode::ANSI_X9_23: return "ANSI X9.23 Padding";
            case PaddingMode::PKCS7: return "PKCS7 Padding";
            case PaddingMode::ISO_10126: return "ISO 10126 Padding";
            default: return "Unknown";
        }
    }
    
private:
    static Block zeros_padding(const Block& data, size_t block_size) {
        Block padded = data;
        padded.resize(block_size, 0x00);
        return padded;
    }
    
    static Block zeros_unpadding(const Block& data) {
        Block unpadded = data;
        // Удаляем нули с конца
        while (!unpadded.empty() && unpadded.back() == 0x00) {
            unpadded.pop_back();
        }
        return unpadded;
    }
    
    static Block ansi_x9_23_padding(const Block& data, size_t block_size) {
        size_t pad_len = block_size - data.size() % block_size;
        Block padded = data;
        
        if (pad_len == 0) {
            pad_len = block_size;
        }
        
        padded.resize(data.size() + pad_len, 0x00);
        padded.back() = static_cast<Byte>(pad_len);
        return padded;
    }
    
    static Block ansi_x9_23_unpadding(const Block& data) {
        if (data.empty()) return data;
        
        Byte pad_len = data.back();
        if (pad_len == 0 || pad_len > data.size()) {
            return data; // Некорректное дополнение
        }
        
        // Проверяем, что последние pad_len-1 байт - нули
        for (size_t i = data.size() - pad_len; i < data.size() - 1; ++i) {
            if (data[i] != 0x00) {
                return data; // Некорректное дополнение
            }
        }
        
        Block unpadded(data.begin(), data.end() - pad_len);
        return unpadded;
    }
    
    static Block pkcs7_padding(const Block& data, size_t block_size) {
        size_t pad_len = block_size - data.size() % block_size;
        Block padded = data;
        
        if (pad_len == 0) {
            pad_len = block_size;
        }
        
        padded.resize(data.size() + pad_len, static_cast<Byte>(pad_len));
        return padded;
    }
    
    static Block pkcs7_unpadding(const Block& data) {
        if (data.empty()) return data;
        
        Byte pad_len = data.back();
        if (pad_len == 0 || pad_len > data.size()) {
            return data; // Некорректное дополнение
        }
        
        // Проверяем, что все байты дополнения равны pad_len
        for (size_t i = data.size() - pad_len; i < data.size(); ++i) {
            if (data[i] != pad_len) {
                return data; // Некорректное дополнение
            }
        }
        
        Block unpadded(data.begin(), data.end() - pad_len);
        return unpadded;
    }
    
    static Block iso_10126_padding(const Block& data, size_t block_size) {
        static std::mt19937 rng(std::random_device{}());
        static std::uniform_int_distribution<Byte> dist(0, 255);
        
        size_t pad_len = block_size - data.size() % block_size;
        Block padded = data;
        
        if (pad_len == 0) {
            pad_len = block_size;
        }
        
        // Добавляем случайные байты
        for (size_t i = 0; i < pad_len - 1; ++i) {
            padded.push_back(dist(rng));
        }
        // Последний байт - длина дополнения
        padded.push_back(static_cast<Byte>(pad_len));
        
        return padded;
    }
    
    static Block iso_10126_unpadding(const Block& data) {
        if (data.empty()) return data;
        
        Byte pad_len = data.back();
        if (pad_len == 0 || pad_len > data.size()) {
            return data; // Некорректное дополнение
        }
        
        Block unpadded(data.begin(), data.end() - pad_len);
        return unpadded;
    }
};

// Базовый класс для режимов шифрования
class CipherModeBase {
protected:
    std::unique_ptr<TwofishCipher> cipher_;
    Block iv_;
    bool needs_iv_;
    PaddingMode padding_mode_;
    
public:
    CipherModeBase(const std::vector<Byte>& key, const Block& iv, Polynomial poly, 
                   PaddingMode padding, bool needs_iv = true)
        : iv_(iv), needs_iv_(needs_iv), padding_mode_(padding) {
        cipher_ = std::make_unique<TwofishCipher>(key, poly);
    }
    
    virtual ~CipherModeBase() = default;
    
    virtual Block encrypt(const Block& plaintext) = 0;
    virtual Block decrypt(const Block& ciphertext) = 0;
    
    virtual void reset() {}
    
    void set_padding_mode(PaddingMode mode) {
        padding_mode_ = mode;
    }
    
    PaddingMode get_padding_mode() const {
        return padding_mode_;
    }
    
    virtual std::vector<Byte> encrypt_data(const std::vector<Byte>& data) {
        std::vector<Byte> result;
        size_t block_size = cipher_->get_block_size();
        
        for (size_t i = 0; i < data.size(); i += block_size) {
            Block block(data.begin() + i, 
                       data.begin() + std::min(i + block_size, data.size()));
            
            // Применяем выбранный режим набивки
            if (block.size() < block_size) {
                block = PaddingUtils::apply_padding(block, block_size, padding_mode_);
            }
            
            Block encrypted = encrypt(block);
            result.insert(result.end(), encrypted.begin(), encrypted.end());
        }
        
        // Если данные уже кратны размеру блока, добавляем дополнительный блок с набивкой
        if (data.size() % block_size == 0) {
            Block full_block(block_size, static_cast<Byte>(block_size));
            Block padded_block = PaddingUtils::apply_padding(full_block, block_size, padding_mode_);
            Block encrypted = encrypt(padded_block);
            result.insert(result.end(), encrypted.begin(), encrypted.end());
        }
        
        return result;
    }
    
    virtual std::vector<Byte> decrypt_data(const std::vector<Byte>& data) {
        std::vector<Byte> result;
        size_t block_size = cipher_->get_block_size();
        
        if (data.size() % block_size != 0) {
            throw std::invalid_argument("Data size must be multiple of block size");
        }
        
        for (size_t i = 0; i < data.size(); i += block_size) {
            Block block(data.begin() + i, data.begin() + i + block_size);
            Block decrypted = decrypt(block);
            
            // Удаляем набивку только для последнего блока
            if (i + block_size == data.size()) {
                decrypted = PaddingUtils::remove_padding(decrypted, padding_mode_);
            }
            
            result.insert(result.end(), decrypted.begin(), decrypted.end());
        }
        return result;
    }
};

// Реализации конкретных режимов шифрования

class ECBMode : public CipherModeBase {
public:
    ECBMode(const std::vector<Byte>& key, const Block& iv, Polynomial poly, PaddingMode padding)
        : CipherModeBase(key, iv, poly, padding, false) {}
    
    Block encrypt(const Block& plaintext) override {
        return cipher_->encrypt_block(plaintext);
    }
    
    Block decrypt(const Block& ciphertext) override {
        return cipher_->decrypt_block(ciphertext);
    }
};

class CBCMode : public CipherModeBase {
private:
    Block current_iv_;
    
public:
    CBCMode(const std::vector<Byte>& key, const Block& iv, Polynomial poly, PaddingMode padding)
        : CipherModeBase(key, iv, poly, padding), current_iv_(iv) {}
    
    Block encrypt(const Block& plaintext) override {
        Block xored(plaintext.size());
        for (size_t i = 0; i < plaintext.size(); ++i) {
            xored[i] = plaintext[i] ^ current_iv_[i];
        }
        Block ciphertext = cipher_->encrypt_block(xored);
        current_iv_ = ciphertext;
        return ciphertext;
    }
    
    Block decrypt(const Block& ciphertext) override {
        Block decrypted = cipher_->decrypt_block(ciphertext);
        Block plaintext(decrypted.size());
        for (size_t i = 0; i < decrypted.size(); ++i) {
            plaintext[i] = decrypted[i] ^ current_iv_[i];
        }
        current_iv_ = ciphertext;
        return plaintext;
    }
    
    void reset() override {
        current_iv_ = iv_;
    }
};

class PCBCMode : public CipherModeBase {
private:
    Block current_iv_;
    
public:
    PCBCMode(const std::vector<Byte>& key, const Block& iv, Polynomial poly, PaddingMode padding)
        : CipherModeBase(key, iv, poly, padding), current_iv_(iv) {}
    
    Block encrypt(const Block& plaintext) override {
        Block xored(plaintext.size());
        for (size_t i = 0; i < plaintext.size(); ++i) {
            xored[i] = plaintext[i] ^ current_iv_[i];
        }
        Block ciphertext = cipher_->encrypt_block(xored);
        
        // PCBC: next IV = plaintext XOR ciphertext
        Block new_iv(plaintext.size());
        for (size_t i = 0; i < plaintext.size(); ++i) {
            new_iv[i] = plaintext[i] ^ ciphertext[i];
        }
        current_iv_ = new_iv;
        
        return ciphertext;
    }
    
    Block decrypt(const Block& ciphertext) override {
        Block decrypted = cipher_->decrypt_block(ciphertext);
        Block plaintext(decrypted.size());
        for (size_t i = 0; i < decrypted.size(); ++i) {
            plaintext[i] = decrypted[i] ^ current_iv_[i];
        }
        
        // PCBC: next IV = plaintext XOR ciphertext  
        Block new_iv(plaintext.size());
        for (size_t i = 0; i < plaintext.size(); ++i) {
            new_iv[i] = plaintext[i] ^ ciphertext[i];
        }
        current_iv_ = new_iv;
        
        return plaintext;
    }
    
    void reset() override {
        current_iv_ = iv_;
    }
};

class CFBMode : public CipherModeBase {
private:
    Block current_iv_;
    
public:
    CFBMode(const std::vector<Byte>& key, const Block& iv, Polynomial poly, PaddingMode padding)
        : CipherModeBase(key, iv, poly, padding), current_iv_(iv) {}
    
    Block encrypt(const Block& plaintext) override {
        Block encrypted_iv = cipher_->encrypt_block(current_iv_);
        Block ciphertext(plaintext.size());
        for (size_t i = 0; i < plaintext.size(); ++i) {
            ciphertext[i] = plaintext[i] ^ encrypted_iv[i];
        }
        current_iv_ = ciphertext;
        return ciphertext;
    }
    
    Block decrypt(const Block& ciphertext) override {
        Block encrypted_iv = cipher_->encrypt_block(current_iv_);
        Block plaintext(ciphertext.size());
        for (size_t i = 0; i < ciphertext.size(); ++i) {
            plaintext[i] = ciphertext[i] ^ encrypted_iv[i];
        }
        current_iv_ = ciphertext;
        return plaintext;
    }
    
    void reset() override {
        current_iv_ = iv_;
    }
};

class OFBMode : public CipherModeBase {
private:
    Block current_iv_;
    
public:
    OFBMode(const std::vector<Byte>& key, const Block& iv, Polynomial poly, PaddingMode padding)
        : CipherModeBase(key, iv, poly, padding), current_iv_(iv) {}
    
    Block encrypt(const Block& plaintext) override {
        current_iv_ = cipher_->encrypt_block(current_iv_);
        Block ciphertext(plaintext.size());
        for (size_t i = 0; i < plaintext.size(); ++i) {
            ciphertext[i] = plaintext[i] ^ current_iv_[i];
        }
        return ciphertext;
    }
    
    Block decrypt(const Block& ciphertext) override {
        // OFB симметричен
        current_iv_ = cipher_->encrypt_block(current_iv_);
        Block plaintext(ciphertext.size());
        for (size_t i = 0; i < ciphertext.size(); ++i) {
            plaintext[i] = ciphertext[i] ^ current_iv_[i];
        }
        return plaintext;
    }
    
    void reset() override {
        current_iv_ = iv_;
    }
};

class CTRMode : public CipherModeBase {
private:
    Block counter_;
    
    void increment_counter() {
        for (int i = 15; i >= 0; --i) {
            if (++counter_[i] != 0) break;
        }
    }
    
public:
    CTRMode(const std::vector<Byte>& key, const Block& iv, Polynomial poly, PaddingMode padding)
        : CipherModeBase(key, iv, poly, padding), counter_(iv) {}
    
    Block encrypt(const Block& plaintext) override {
        Block encrypted_counter = cipher_->encrypt_block(counter_);
        Block ciphertext(plaintext.size());
        for (size_t i = 0; i < plaintext.size(); ++i) {
            ciphertext[i] = plaintext[i] ^ encrypted_counter[i];
        }
        increment_counter();
        return ciphertext;
    }
    
    Block decrypt(const Block& ciphertext) override {
        // CTR симметричен
        return encrypt(ciphertext);
    }
    
    void reset() override {
        counter_ = iv_;
    }
};

class RandomDeltaMode : public CipherModeBase {
private:
    std::mt19937 rng_;
    std::uniform_int_distribution<Byte> dist_;
    Block current_delta_;
    bool delta_generated_;

    void generate_delta() {
        for (size_t i = 0; i < current_delta_.size(); ++i) {
            current_delta_[i] = dist_(rng_);
        }
        delta_generated_ = true;
    }

public:
    RandomDeltaMode(const std::vector<Byte>& key, const Block& iv, Polynomial poly, PaddingMode padding)
        : CipherModeBase(key, iv, poly, padding), 
          rng_(std::random_device{}()), 
          dist_(0, 255),
          current_delta_(iv.size(), 0),
          delta_generated_(false) {
        // Используем IV как seed для детерминированной генерации дельты
        uint32_t seed = 0;
        for (size_t i = 0; i < std::min(iv.size(), size_t(4)); ++i) {
            seed = (seed << 8) | iv[i];
        }
        rng_.seed(seed);
        generate_delta();
    }
    
    Block encrypt(const Block& plaintext) override {
        if (!delta_generated_) {
            generate_delta();
        }
        
        // Применяем дельту к открытому тексту
        Block modified(plaintext.size());
        for (size_t i = 0; i < plaintext.size(); ++i) {
            modified[i] = plaintext[i] ^ current_delta_[i % current_delta_.size()];
        }
        
        // Шифруем модифицированный текст
        Block ciphertext = cipher_->encrypt_block(modified);
        
        // Генерируем новую дельту для следующего блока
        generate_delta();
        
        return ciphertext;
    }
    
    Block decrypt(const Block& ciphertext) override {
        if (!delta_generated_) {
            generate_delta();
        }
        
        // Дешифруем
        Block decrypted = cipher_->decrypt_block(ciphertext);
        
        // Убираем дельту
        Block plaintext(decrypted.size());
        for (size_t i = 0; i < decrypted.size(); ++i) {
            plaintext[i] = decrypted[i] ^ current_delta_[i % current_delta_.size()];
        }
        
        // Генерируем новую дельту для следующего блока
        generate_delta();
        
        return plaintext;
    }
    
    void reset() override {
        // Сбрасываем генератор к начальному состоянию
        uint32_t seed = 0;
        for (size_t i = 0; i < std::min(iv_.size(), size_t(4)); ++i) {
            seed = (seed << 8) | iv_[i];
        }
        rng_.seed(seed);
        delta_generated_ = false;
        generate_delta();
    }
};

// Фабрика для создания режимов шифрования
class CipherModeFactory {
public:
    static std::unique_ptr<CipherModeBase> create_mode(
        CipherMode mode,
        const std::vector<Byte>& key,
        const Block& iv,
        PaddingMode padding = PaddingMode::PKCS7,
        Polynomial poly = Polynomial::GF_256) {
        
        switch (mode) {
            case CipherMode::ECB:
                return std::make_unique<ECBMode>(key, iv, poly, padding);
            case CipherMode::CBC:
                return std::make_unique<CBCMode>(key, iv, poly, padding);
            case CipherMode::PCBC:
                return std::make_unique<PCBCMode>(key, iv, poly, padding);
            case CipherMode::CFB:
                return std::make_unique<CFBMode>(key, iv, poly, padding);
            case CipherMode::OFB:
                return std::make_unique<OFBMode>(key, iv, poly, padding);
            case CipherMode::CTR:
                return std::make_unique<CTRMode>(key, iv, poly, padding);
            case CipherMode::RANDOM_DELTA:
                return std::make_unique<RandomDeltaMode>(key, iv, poly, padding);
            default:
                throw std::invalid_argument("Unsupported cipher mode");
        }
    }
    
    static std::string cipher_mode_to_string(CipherMode mode) {
        switch (mode) {
            case CipherMode::ECB: return "ECB";
            case CipherMode::CBC: return "CBC";
            case CipherMode::PCBC: return "PCBC";
            case CipherMode::CFB: return "CFB";
            case CipherMode::OFB: return "OFB";
            case CipherMode::CTR: return "CTR";
            case CipherMode::RANDOM_DELTA: return "Random Delta";
            default: return "Unknown";
        }
    }
};

// Утилиты для вывода
class OutputUtils {
public:
    static std::string bytes_to_hex(const std::vector<Byte>& data) {
        std::stringstream ss;
        ss << std::hex << std::uppercase << std::setfill('0');
        for (size_t i = 0; i < data.size(); ++i) {
            ss << std::setw(2) << static_cast<int>(data[i]);
            if (i < data.size() - 1) {
                if ((i + 1) % 16 == 0) ss << "\n               ";
                else ss << " ";
            }
        }
        return ss.str();
    }
    
    static std::string bytes_to_string(const std::vector<Byte>& data) {
        return std::string(data.begin(), data.end());
    }
    
    static void print_hex(const std::string& label, const std::vector<Byte>& data, bool full = true) {
        std::cout << label << " (" << data.size() << " bytes):\n";
        if (full || data.size() <= 64) {
            std::cout << "               " << bytes_to_hex(data) << std::endl;
        } else {
            auto first_part = std::vector<Byte>(data.begin(), data.begin() + 32);
            auto last_part = std::vector<Byte>(data.end() - 32, data.end());
            std::cout << "               " << bytes_to_hex(first_part) << " ... " << bytes_to_hex(last_part) << std::endl;
        }
    }
    
    static void print_text(const std::string& label, const std::vector<Byte>& data) {
        std::cout << label << " (" << data.size() << " bytes): \"";
        for (Byte b : data) {
            if (b >= 32 && b <= 126) {
                std::cout << static_cast<char>(b);
            } else {
                std::cout << "\\x" << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(b);
            }
        }
        std::cout << "\"" << std::dec << std::endl;
    }
};

} // namespace Twofish

// Функции для пользовательского интерфейса
namespace UserInterface {

using namespace Twofish;

void display_menu() {
    std::cout << "\n" << std::string(80, '=') << std::endl;
    std::cout << "              TWOFISH ENCRYPTION DEMONSTRATION" << std::endl;
    std::cout << std::string(80, '=') << std::endl;
    
    std::cout << "\nAVAILABLE CIPHER MODES:\n";
    std::cout << "1. ECB (Electronic Codebook)\n";
    std::cout << "2. CBC (Cipher Block Chaining)\n";
    std::cout << "3. PCBC (Propagating Cipher Block Chaining)\n";
    std::cout << "4. CFB (Cipher Feedback)\n";
    std::cout << "5. OFB (Output Feedback)\n";
    std::cout << "6. CTR (Counter)\n";
    std::cout << "7. Random Delta\n";
    
    std::cout << "\nAVAILABLE PADDING MODES:\n";
    std::cout << "1. Zeros Padding\n";
    std::cout << "2. ANSI X9.23 Padding\n";
    std::cout << "3. PKCS7 Padding\n";
    std::cout << "4. ISO 10126 Padding\n";
    
    std::cout << "\n0. Exit\n";
    std::cout << std::string(80, '-') << std::endl;
}

CipherMode select_cipher_mode() {
    int choice;
    while (true) {
        std::cout << "\nSelect cipher mode (1-7, 0 to exit): ";
        std::cin >> choice;
        
        if (std::cin.fail()) {
            std::cin.clear();
            std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
            std::cout << "Invalid input. Please enter a number.\n";
            continue;
        }
        
        switch (choice) {
            case 0: exit(0);
            case 1: return CipherMode::ECB;
            case 2: return CipherMode::CBC;
            case 3: return CipherMode::PCBC;
            case 4: return CipherMode::CFB;
            case 5: return CipherMode::OFB;
            case 6: return CipherMode::CTR;
            case 7: return CipherMode::RANDOM_DELTA;
            default:
                std::cout << "Invalid choice. Please select 1-7 or 0 to exit.\n";
        }
    }
}

PaddingMode select_padding_mode() {
    int choice;
    while (true) {
        std::cout << "\nSelect padding mode (1-4): ";
        std::cin >> choice;
        
        if (std::cin.fail()) {
            std::cin.clear();
            std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
            std::cout << "Invalid input. Please enter a number.\n";
            continue;
        }
        
        switch (choice) {
            case 1: return PaddingMode::ZEROS;
            case 2: return PaddingMode::ANSI_X9_23;
            case 3: return PaddingMode::PKCS7;
            case 4: return PaddingMode::ISO_10126;
            default:
                std::cout << "Invalid choice. Please select 1-4.\n";
        }
    }
}

std::string get_user_input_text() {
    std::string text;
    std::cout << "\nEnter text to encrypt (or press Enter for default): ";
    std::cin.ignore(); // Очищаем буфер
    std::getline(std::cin, text);
    
    if (text.empty()) {
        text = "This is a test message for Twofish encryption with selected padding mode!";
        std::cout << "Using default text: \"" << text << "\"\n";
    }
    
    return text;
}

bool ask_continue() {
    char choice;
    std::cout << "\nDo you want to test another mode? (y/n): ";
    std::cin >> choice;
    return (choice == 'y' || choice == 'Y');
}

void test_selected_mode(CipherMode cipher_mode, PaddingMode padding_mode, const std::string& text) {
    using namespace Twofish;
    
    // Ключ и IV
    std::vector<Byte> key = {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
                            0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10};
    Block iv(16, 0xAA);
    
    std::vector<Byte> data(text.begin(), text.end());
    
    std::cout << "\n" << std::string(80, '=') << std::endl;
    std::cout << "TESTING: " << CipherModeFactory::cipher_mode_to_string(cipher_mode) 
              << " mode with " << PaddingUtils::padding_mode_to_string(padding_mode) << std::endl;
    std::cout << std::string(80, '=') << std::endl;
    
    std::cout << "\nConfiguration:\n";
    std::cout << "- Cipher mode: " << CipherModeFactory::cipher_mode_to_string(cipher_mode) << "\n";
    std::cout << "- Padding mode: " << PaddingUtils::padding_mode_to_string(padding_mode) << "\n";
    std::cout << "- Key: 16 bytes (128-bit)\n";
    std::cout << "- IV: 16 bytes\n";
    
    std::cout << "\n" << std::string(80, '-') << std::endl;
    
    try {
        OutputUtils::print_text("Original text", data);
        std::cout << "\n";
        
        // Показываем набивку в действии
        std::cout << "DEMONSTRATING PADDING:\n";
        auto padded_example = PaddingUtils::apply_padding(data, 16, padding_mode);
        OutputUtils::print_hex("Data after " + PaddingUtils::padding_mode_to_string(padding_mode), padded_example);
        std::cout << "\n";
        
        auto cipher = CipherModeFactory::create_mode(cipher_mode, key, iv, padding_mode, Polynomial::GF_256);
        
        // Шифрование
        std::cout << "ENCRYPTION PROCESS:\n";
        auto encrypted = cipher->encrypt_data(data);
        OutputUtils::print_hex("Encrypted data", encrypted, false);
        
        // Сбрасываем состояние для дешифрования
        cipher->reset();
        
        // Дешифрование
        std::cout << "\nDECRYPTION PROCESS:\n";
        auto decrypted = cipher->decrypt_data(encrypted);
        OutputUtils::print_text("Decrypted text", decrypted);
        
        // Проверка
        std::string result(decrypted.begin(), decrypted.end());
        bool success = (text == result);
        std::cout << "\n" << std::string(40, '-') << std::endl;
        std::cout << "VERIFICATION: " << (success ? "SUCCESSFUL" : "FAILED") << std::endl;
        
        if (!success) {
            std::cout << "\nOriginal: \"" << text << "\"\n";
            std::cout << "Decrypted: \"" << result << "\"\n";
        }
        
        // Дополнительная информация
        std::cout << "\n" << std::string(40, '-') << std::endl;
        std::cout << "ADDITIONAL INFORMATION:\n";
        std::cout << "- Original size: " << data.size() << " bytes\n";
        std::cout << "- Padded size: " << ((data.size() + 15) / 16) * 16 << " bytes (after padding)\n";
        std::cout << "- Encrypted size: " << encrypted.size() << " bytes\n";
        
    } catch (const std::exception& e) {
        std::cout << "\nERROR: " << e.what() << std::endl;
    }
    
    std::cout << std::string(80, '=') << std::endl;
}

void test_all_padding_modes_for_cipher(CipherMode cipher_mode) {
    using namespace Twofish;
    
    std::cout << "\n" << std::string(80, '=') << std::endl;
    std::cout << "COMPARING ALL PADDING MODES FOR " 
              << CipherModeFactory::cipher_mode_to_string(cipher_mode) << " MODE" << std::endl;
    std::cout << std::string(80, '=') << std::endl;
    
    // Ключ и IV
    std::vector<Byte> key = {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
                            0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10};
    Block iv(16, 0xAA);
    
    std::string test_text = "Test message for padding comparison!";
    std::vector<Byte> data(test_text.begin(), test_text.end());
    
    std::vector<std::pair<PaddingMode, std::string>> padding_modes = {
        {PaddingMode::ZEROS, "Zeros Padding"},
        {PaddingMode::ANSI_X9_23, "ANSI X9.23 Padding"},
        {PaddingMode::PKCS7, "PKCS7 Padding"},
        {PaddingMode::ISO_10126, "ISO 10126 Padding"}
    };
    
    for (const auto& [padding, padding_name] : padding_modes) {
        std::cout << "\n--- " << padding_name << " ---" << std::endl;
        
        try {
            auto cipher = CipherModeFactory::create_mode(cipher_mode, key, iv, padding, Polynomial::GF_256);
            
            // Шифрование
            auto encrypted = cipher->encrypt_data(data);
            OutputUtils::print_hex("Encrypted", encrypted, false);
            
            // Дешифрование
            cipher->reset();
            auto decrypted = cipher->decrypt_data(encrypted);
            
            // Проверка
            std::string result(decrypted.begin(), decrypted.end());
            bool success = (test_text == result);
            std::cout << "Success: " << (success ? "YES" : "NO") << std::endl;
            
        } catch (const std::exception& e) {
            std::cout << "Error: " << e.what() << std::endl;
        }
    }
}

void run_user_mode() {
    while (true) {
        display_menu();
        
        CipherMode cipher_mode = select_cipher_mode();
        PaddingMode padding_mode = select_padding_mode();
        
        std::string text = get_user_input_text();
        
        test_selected_mode(cipher_mode, padding_mode, text);
        
        if (!ask_continue()) {
            break;
        }
    }
}

void run_auto_test() {
    using namespace Twofish;
    
    std::cout << "\n" << std::string(80, '=') << std::endl;
    std::cout << "             AUTOMATIC TEST OF ALL MODE COMBINATIONS" << std::endl;
    std::cout << std::string(80, '=') << std::endl;
    
    std::vector<CipherMode> cipher_modes = {
        CipherMode::ECB, CipherMode::CBC, CipherMode::PCBC,
        CipherMode::CFB, CipherMode::OFB, CipherMode::CTR,
        CipherMode::RANDOM_DELTA
    };
    
    std::vector<PaddingMode> padding_modes = {
        PaddingMode::ZEROS, PaddingMode::ANSI_X9_23,
        PaddingMode::PKCS7, PaddingMode::ISO_10126
    };
    
    std::string test_text = "Quick test for all modes";
    
    for (auto cipher_mode : cipher_modes) {
        for (auto padding_mode : padding_modes) {
            try {
                std::cout << "\nTesting " << CipherModeFactory::cipher_mode_to_string(cipher_mode)
                          << " with " << PaddingUtils::padding_mode_to_string(padding_mode) << "... ";
                
                // Ключ и IV
                std::vector<Byte> key = {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
                                       0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10};
                Block iv(16, 0xAA);
                
                std::vector<Byte> data(test_text.begin(), test_text.end());
                
                auto cipher = CipherModeFactory::create_mode(cipher_mode, key, iv, padding_mode, Polynomial::GF_256);
                auto encrypted = cipher->encrypt_data(data);
                cipher->reset();
                auto decrypted = cipher->decrypt_data(encrypted);
                
                std::string result(decrypted.begin(), decrypted.end());
                bool success = (test_text == result);
                
                std::cout << (success ? "PASS" : "FAIL") << std::endl;
                
            } catch (const std::exception& e) {
                std::cout << "ERROR: " << e.what() << std::endl;
            }
        }
    }
}

} // namespace UserInterface

int main() {
    using namespace UserInterface;
    
    std::cout << "TWOFISH ENCRYPTION DEMONSTRATION WITH PADDING MODES\n";
    
    int choice;
    while (true) {
        std::cout << "\nMAIN MENU:\n";
        std::cout << "1. Interactive mode (choose modes and text)\n";
        std::cout << "2. Automatic test all combinations\n";
        std::cout << "3. Test specific cipher mode with all padding modes\n";
        std::cout << "0. Exit\n";
        std::cout << "\nSelect option: ";
        
        std::cin >> choice;
        
        if (std::cin.fail()) {
            std::cin.clear();
            std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
            std::cout << "Invalid input. Please enter a number.\n";
            continue;
        }
        
        switch (choice) {
            case 0:
                std::cout << "Goodbye!\n";
                return 0;
            case 1:
                run_user_mode();
                break;
            case 2:
                run_auto_test();
                break;
            case 3: {
                std::cout << "\nSelect cipher mode for comparison:\n";
                Twofish::CipherMode mode = select_cipher_mode();
                test_all_padding_modes_for_cipher(mode);
                break;
            }
            default:
                std::cout << "Invalid choice. Please select 0-3.\n";
        }
    }
    
    return 0;
}