#include "rijndael.h"
#include <stdexcept>
#include <algorithm>
#include <memory>
#include <iostream>

using namespace std;

// Одно определение ROTL8
static uint8_t ROTL8(uint8_t x, uint8_t shift) {
    return (x << shift) | (x >> (8 - shift));
}

const uint8_t RijndaelKeyExpansion::RCON[11] = {
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36
};

GF28 RijndaelKeyExpansion::sbox[256];
GF28 RijndaelKeyExpansion::inv_sbox[256];
bool RijndaelKeyExpansion::sbox_initialized = false;

GF28 RijndaelBlockCipher::sbox[256];
GF28 RijndaelBlockCipher::inv_sbox[256];
bool RijndaelBlockCipher::sbox_initialized = false;

const uint8_t RijndaelBlockCipher::MIX_MATRIX[4][4] = {
    {0x02, 0x03, 0x01, 0x01},
    {0x01, 0x02, 0x03, 0x01},
    {0x01, 0x01, 0x02, 0x03},
    {0x03, 0x01, 0x01, 0x02}
};

const uint8_t RijndaelBlockCipher::INV_MIX_MATRIX[4][4] = {
    {0x0E, 0x0B, 0x0D, 0x09},
    {0x09, 0x0E, 0x0B, 0x0D},
    {0x0D, 0x09, 0x0E, 0x0B},
    {0x0B, 0x0D, 0x09, 0x0E}
};

// Конструктор RijndaelKeyExpansion
RijndaelKeyExpansion::RijndaelKeyExpansion(uint16_t irreducible_poly,
                                         size_t block_bits, 
                                         size_t key_bits) 
    : irreducible_poly(irreducible_poly) {
    
    // Устанавливаем полином
    GF28::set_irreducible_poly(irreducible_poly);
    
    nb = block_bits / 32;
    nk = key_bits / 32;
    
    // Определяем количество раундов
    if (block_bits == 128) {
        if (key_bits == 128) nr = 10;
        else if (key_bits == 192) nr = 12;
        else nr = 14; // key_bits == 256
    } else if (block_bits == 192) {
        if (key_bits == 128) nr = 12;
        else if (key_bits == 192) nr = 12;
        else nr = 14; // key_bits == 256
    } else { // block_bits == 256
        if (key_bits == 128) nr = 14;
        else if (key_bits == 192) nr = 14;
        else nr = 14; // key_bits == 256
    }
    
    if (!sbox_initialized) {
        initialize_sbox();
    }
}

// Инициализация S-блоков
void RijndaelKeyExpansion::initialize_sbox() {
    // Стандартная таблица S-box для AES
    uint8_t sbox_table[256] = {
        0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
        0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
        0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
        0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
        0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
        0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
        0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
        0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
        0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
        0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
        0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
        0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
        0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
        0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
        0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
        0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16
    };
    
    // Заполняем S-box
    for (int i = 0; i < 256; i++) {
        sbox[i] = GF28(sbox_table[i]);
    }
    
    // Создаем обратный S-box
    for (int i = 0; i < 256; i++) {
        inv_sbox[sbox_table[i]] = GF28(i);
    }
    
    sbox_initialized = true;
}

uint8_t RijndaelKeyExpansion::sub_byte(uint8_t x) {
    return sbox[x].get_value();
}

RoundKeys RijndaelKeyExpansion::expandKey(const ByteArray& key) {
    if (key.size() != nk * 4) {
        throw runtime_error("Invalid key size. Expected " + to_string(nk * 4) + 
                           " bytes, got " + to_string(key.size()));
    }
    
    RoundKeys round_keys;
    vector<uint8_t> w(4 * nb * (nr + 1), 0);
    
    // Копируем исходный ключ
    for (size_t i = 0; i < 4 * nk; i++) {
        w[i] = key[i];
    }
    
    // Расширяем ключ
    for (size_t i = nk; i < nb * (nr + 1); i++) {
        uint8_t temp[4];
        for (size_t j = 0; j < 4; j++) {
            temp[j] = w[4*(i-1) + j];
        }
        
        if (i % nk == 0) {
            // RotWord
            uint8_t t = temp[0];
            temp[0] = temp[1];
            temp[1] = temp[2];
            temp[2] = temp[3];
            temp[3] = t;
            
            // SubWord
            for (size_t j = 0; j < 4; j++) {
                temp[j] = sub_byte(temp[j]);
            }
            
            // Rcon
            temp[0] ^= RCON[i/nk];
        } else if (nk > 6 && i % nk == 4) {
            // SubWord
            for (size_t j = 0; j < 4; j++) {
                temp[j] = sub_byte(temp[j]);
            }
        }
        
        for (size_t j = 0; j < 4; j++) {
            w[4*i + j] = w[4*(i-nk) + j] ^ temp[j];
        }
    }
    
    // Формируем раундовые ключи
    for (size_t r = 0; r <= nr; r++) {
        ByteArray round_key(4 * nb);
        for (size_t i = 0; i < 4 * nb; i++) {
            round_key[i] = w[4*nb*r + i];
        }
        round_keys.push_back(round_key);
    }
    
    return round_keys;
}

// Конструктор RijndaelBlockCipher
RijndaelBlockCipher::RijndaelBlockCipher(uint16_t irreducible_poly,
                                       size_t block_bits)
    : irreducible_poly(irreducible_poly) {
    
    // Устанавливаем полином
    GF28::set_irreducible_poly(irreducible_poly);
    nb = block_bits / 32;
    
    if (!sbox_initialized) {
        initialize_sbox();
    }
}

void RijndaelBlockCipher::initialize_sbox() {
    // Используем ту же таблицу, что и в KeyExpansion
    uint8_t sbox_table[256] = {
        0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
        0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
        0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
        0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
        0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
        0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
        0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
        0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
        0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
        0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
        0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
        0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
        0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
        0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
        0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
        0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16
    };
    
    // Заполняем S-box
    for (int i = 0; i < 256; i++) {
        sbox[i] = GF28(sbox_table[i]);
    }
    
    // Создаем обратный S-box
    for (int i = 0; i < 256; i++) {
        inv_sbox[sbox_table[i]] = GF28(i);
    }
    
    sbox_initialized = true;
}

void RijndaelBlockCipher::sub_bytes(ByteArray& state) {
    for (size_t i = 0; i < state.size(); i++) {
        state[i] = sbox[state[i]].get_value();
    }
}

void RijndaelBlockCipher::inv_sub_bytes(ByteArray& state) {
    for (size_t i = 0; i < state.size(); i++) {
        state[i] = inv_sbox[state[i]].get_value();
    }
}

void RijndaelBlockCipher::shift_rows(ByteArray& state) {
    size_t cols = nb;
    
    for (size_t row = 1; row < 4; row++) {
        // Создаем временную копию строки
        ByteArray temp(cols);
        for (size_t col = 0; col < cols; col++) {
            temp[col] = state[row + 4 * col];
        }
        
        // Циклический сдвиг влево на row позиций
        for (size_t col = 0; col < cols; col++) {
            state[row + 4 * col] = temp[(col + row) % cols];
        }
    }
}

// Исправленные методы inv_shift_rows для работы с разными размерами блоков
void RijndaelBlockCipher::inv_shift_rows(ByteArray& state) {
    size_t cols = nb;
    
    for (size_t row = 1; row < 4; row++) {
        // Создаем временную копию строки
        ByteArray temp(cols);
        for (size_t col = 0; col < cols; col++) {
            temp[col] = state[row + 4 * col];
        }
        
        // Циклический сдвиг вправо на row позиций
        for (size_t col = 0; col < cols; col++) {
            state[row + 4 * col] = temp[(col - row + cols) % cols];
        }
    }
}

void RijndaelBlockCipher::mix_columns(ByteArray& state) {
    for (size_t i = 0; i < nb; i++) {
        uint8_t s0 = state[4*i];
        uint8_t s1 = state[4*i+1];
        uint8_t s2 = state[4*i+2];
        uint8_t s3 = state[4*i+3];
        
        state[4*i]   = GF28::multiply_raw(0x02, s0) ^ 
                      GF28::multiply_raw(0x03, s1) ^ 
                      s2 ^ s3;
        state[4*i+1] = s0 ^ 
                      GF28::multiply_raw(0x02, s1) ^ 
                      GF28::multiply_raw(0x03, s2) ^ 
                      s3;
        state[4*i+2] = s0 ^ s1 ^ 
                      GF28::multiply_raw(0x02, s2) ^ 
                      GF28::multiply_raw(0x03, s3);
        state[4*i+3] = GF28::multiply_raw(0x03, s0) ^ 
                      s1 ^ s2 ^ 
                      GF28::multiply_raw(0x02, s3);
    }
}

void RijndaelBlockCipher::inv_mix_columns(ByteArray& state) {
    for (size_t i = 0; i < nb; i++) {
        uint8_t s0 = state[4*i];
        uint8_t s1 = state[4*i+1];
        uint8_t s2 = state[4*i+2];
        uint8_t s3 = state[4*i+3];
        
        state[4*i]   = GF28::multiply_raw(0x0E, s0) ^ 
                      GF28::multiply_raw(0x0B, s1) ^ 
                      GF28::multiply_raw(0x0D, s2) ^ 
                      GF28::multiply_raw(0x09, s3);
        state[4*i+1] = GF28::multiply_raw(0x09, s0) ^ 
                      GF28::multiply_raw(0x0E, s1) ^ 
                      GF28::multiply_raw(0x0B, s2) ^ 
                      GF28::multiply_raw(0x0D, s3);
        state[4*i+2] = GF28::multiply_raw(0x0D, s0) ^ 
                      GF28::multiply_raw(0x09, s1) ^ 
                      GF28::multiply_raw(0x0E, s2) ^ 
                      GF28::multiply_raw(0x0B, s3);
        state[4*i+3] = GF28::multiply_raw(0x0B, s0) ^ 
                      GF28::multiply_raw(0x0D, s1) ^ 
                      GF28::multiply_raw(0x09, s2) ^ 
                      GF28::multiply_raw(0x0E, s3);
    }
}

void RijndaelBlockCipher::add_round_key(ByteArray& state, const ByteArray& round_key) {
    for (size_t i = 0; i < state.size() && i < round_key.size(); i++) {
        state[i] ^= round_key[i];
    }
}

// Исправленные методы encryptBlock и decryptBlock
ByteArray RijndaelBlockCipher::encryptBlock(const ByteArray& block, const ByteArray& roundKey) {
    size_t block_bytes = nb * 4;
    
    if (block.size() != block_bytes) {
        throw runtime_error("Invalid block size for encryption. Expected " + 
                           to_string(block_bytes) + " bytes, got " + 
                           to_string(block.size()));
    }
    
    ByteArray state = block;
    
    // Определяем количество раундов по размеру ключа
    size_t nr = 10; // По умолчанию AES-128
    
    if (roundKey.size() >= 208) { // AES-192
        nr = 12;
    } else if (roundKey.size() >= 240) { // AES-256
        nr = 14;
    }
    
    // Начальный раунд (добавление раундового ключа)
    add_round_key(state, ByteArray(roundKey.begin(), roundKey.begin() + block_bytes));
    
    // Основные раунды
    for (size_t round = 1; round < nr; round++) {
        sub_bytes(state);
        shift_rows(state);
        mix_columns(state);
        add_round_key(state, ByteArray(roundKey.begin() + round * block_bytes, 
                                      roundKey.begin() + (round + 1) * block_bytes));
    }
    
    // Финальный раунд (без MixColumns)
    sub_bytes(state);
    shift_rows(state);
    add_round_key(state, ByteArray(roundKey.begin() + nr * block_bytes, 
                                  roundKey.begin() + (nr + 1) * block_bytes));
    
    return state;
}

ByteArray RijndaelBlockCipher::decryptBlock(const ByteArray& block, const ByteArray& roundKey) {
    size_t block_bytes = nb * 4;
    
    if (block.size() != block_bytes) {
        throw runtime_error("Invalid block size for decryption. Expected " + 
                           to_string(block_bytes) + " bytes, got " + 
                           to_string(block.size()));
    }
    
    ByteArray state = block;
    
    // Определяем количество раундов
    size_t nr = 10; // По умолчанию AES-128
    
    if (roundKey.size() >= 208) { // AES-192
        nr = 12;
    } else if (roundKey.size() >= 240) { // AES-256
        nr = 14;
    }
    
    add_round_key(state, ByteArray(roundKey.begin() + nr * block_bytes, 
                                  roundKey.begin() + (nr + 1) * block_bytes));
    inv_shift_rows(state);
    inv_sub_bytes(state);
    
    // Основные раунды
    for (size_t round = nr - 1; round > 0; round--) {
        add_round_key(state, ByteArray(roundKey.begin() + round * block_bytes, 
                                      roundKey.begin() + (round + 1) * block_bytes));
        inv_mix_columns(state);
        inv_shift_rows(state);
        inv_sub_bytes(state);
    }
    
    // Финальный раунд
    add_round_key(state, ByteArray(roundKey.begin(), roundKey.begin() + block_bytes));
    
    return state;
}

size_t RijndaelBlockCipher::blockSize() const {
    return nb * 4;
}

RijndaelCipher::RijndaelCipher(uint16_t irreducible_poly,
                             size_t block_bits, 
                             size_t key_bits) {
    
    if (block_bits != 128 && block_bits != 192 && block_bits != 256) {
        throw runtime_error("Invalid block size. Must be 128, 192, or 256 bits");
    }
    
    if (key_bits != 128 && key_bits != 192 && key_bits != 256) {
        throw runtime_error("Invalid key size. Must be 128, 192, or 256 bits");
    }
    
    key_expansion_.reset(new RijndaelKeyExpansion(irreducible_poly, block_bits, key_bits));
    block_cipher_.reset(new RijndaelBlockCipher(irreducible_poly, block_bits));
    block_size_ = block_bits / 8;
}

void RijndaelCipher::setKey(const ByteArray& key) {
    size_t expected_size = 4 * key_expansion_->getNk();
    if (key.size() != expected_size) {
        throw runtime_error("Invalid key size. Expected " + 
                           to_string(expected_size) + 
                           " bytes, got " + to_string(key.size()));
    }
    round_keys_ = key_expansion_->expandKey(key);
}

ByteArray RijndaelCipher::encrypt(const ByteArray& data) {
    if (round_keys_.empty()) {
        throw runtime_error("Key not set");
    }
    
    ByteArray result;
    size_t num_blocks = (data.size() + block_size_ - 1) / block_size_;
    
    // Объединяем все раундовые ключи в один
    ByteArray all_round_keys;
    for (const auto& rk : round_keys_) {
        all_round_keys.insert(all_round_keys.end(), rk.begin(), rk.end());
    }
    
    for (size_t i = 0; i < num_blocks; i++) {
        size_t start = i * block_size_;
        size_t end = min(start + block_size_, data.size());
        ByteArray block(data.begin() + start, data.begin() + end);
        
        // Дополняем последний блок если нужно
        if (block.size() < block_size_) {
            size_t padding = block_size_ - block.size();
            block.resize(block_size_, 0);
            block[block_size_ - 1] = padding & 0xFF;
        }
        
        ByteArray encrypted = block_cipher_->encryptBlock(block, all_round_keys);
        result.insert(result.end(), encrypted.begin(), encrypted.end());
    }
    
    return result;
}

ByteArray RijndaelCipher::decrypt(const ByteArray& data) {
    if (round_keys_.empty()) {
        throw runtime_error("Key not set");
    }
    
    if (data.size() % block_size_ != 0) {
        throw runtime_error("Data size must be multiple of block size. Got " + 
                           to_string(data.size()) + " bytes, block size is " + 
                           to_string(block_size_));
    }
    
    ByteArray result;
    size_t num_blocks = data.size() / block_size_;
    
    // Объединяем все раундовые ключи
    ByteArray all_round_keys;
    for (const auto& rk : round_keys_) {
        all_round_keys.insert(all_round_keys.end(), rk.begin(), rk.end());
    }
    
    for (size_t i = 0; i < num_blocks; i++) {
        size_t start = i * block_size_;
        ByteArray block(data.begin() + start, data.begin() + start + block_size_);
        
        ByteArray decrypted = block_cipher_->decryptBlock(block, all_round_keys);
        
        // Удаляем дополнение из последнего блока
        if (i == num_blocks - 1) {
            // Читаем количество padding байт из последнего байта
            uint8_t padding = decrypted[block_size_ - 1];
            if (padding > 0 && padding <= block_size_) {
                decrypted.resize(block_size_ - padding);
            }
        }
        
        result.insert(result.end(), decrypted.begin(), decrypted.end());
    }
    
    return result;
}

size_t RijndaelCipher::blockSize() const {
    return block_size_;
}