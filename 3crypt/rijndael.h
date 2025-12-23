#ifndef RIJNDAEL_H
#define RIJNDAEL_H

#include "lab1task2.h"
#include "gf28.h"
#include <vector>
#include <memory>
#include <array>

class RijndaelKeyExpansion : public IKeyExpansion {
private:
    static const uint8_t RCON[11];
    static GF28 sbox[256];
    static GF28 inv_sbox[256];
    static bool sbox_initialized;
    
    size_t nb;  // Количество столбцов в блоке
    size_t nk;  // Количество столбцов в ключе
    size_t nr;  // Количество раундов
    uint16_t irreducible_poly;
    
    void initialize_sbox();
    uint8_t sub_byte(uint8_t x);
    
public:
    RijndaelKeyExpansion(uint16_t irreducible_poly = 0x11B,
                        size_t block_bits = 128, 
                        size_t key_bits = 128);
    
    RoundKeys expandKey(const ByteArray& key) override;
    
    // Геттеры для приватных полей
    size_t getNb() const { return nb; }
    size_t getNk() const { return nk; }
    size_t getNr() const { return nr; }
};

class RijndaelBlockCipher : public IBlockCipher {
private:
    static GF28 sbox[256];
    static GF28 inv_sbox[256];
    static bool sbox_initialized;
    static const uint8_t MIX_MATRIX[4][4];
    static const uint8_t INV_MIX_MATRIX[4][4];
    
    size_t nb;
    uint16_t irreducible_poly;
    
    void initialize_sbox();
    void sub_bytes(ByteArray& state);
    void inv_sub_bytes(ByteArray& state);
    void shift_rows(ByteArray& state);
    void inv_shift_rows(ByteArray& state);
    void mix_columns(ByteArray& state);
    void inv_mix_columns(ByteArray& state);
    void add_round_key(ByteArray& state, const ByteArray& round_key);
    
public:
    RijndaelBlockCipher(uint16_t irreducible_poly = 0x11B,
                       size_t block_bits = 128);
    
    ByteArray encryptBlock(const ByteArray& block, const ByteArray& roundKey) override;
    ByteArray decryptBlock(const ByteArray& block, const ByteArray& roundKey) override;
    size_t blockSize() const override;
    
    // Геттер
    size_t getNb() const { return nb; }
};

class RijndaelCipher : public ISymmetricAlgorithm {
private:
    std::unique_ptr<RijndaelKeyExpansion> key_expansion_;
    std::unique_ptr<RijndaelBlockCipher> block_cipher_;
    RoundKeys round_keys_;
    size_t block_size_;
    
public:
    RijndaelCipher(uint16_t irreducible_poly = 0x11B, 
                  size_t block_bits = 128, 
                  size_t key_bits = 128);
    
    void setKey(const ByteArray& key) override;
    ByteArray encrypt(const ByteArray& data) override;
    ByteArray decrypt(const ByteArray& data) override;
    size_t blockSize() const override;
    
    const RoundKeys& getRoundKeys() const { return round_keys_; }
};

#endif