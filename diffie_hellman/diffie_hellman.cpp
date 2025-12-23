#include <iostream>
#include <vector>
#include <random>
#include <cmath>
#include <iomanip>
#include <algorithm>

class SimpleAES {
private:
    std::vector<unsigned char> key;
    
    void expandKey(std::vector<unsigned char>& expanded_key) {
        expanded_key = key;
        for (size_t i = key.size(); i < 176; ++i) {
            expanded_key.push_back(expanded_key[i - key.size()] ^ (i % 256));
        }
    }
    
    unsigned char subByte(unsigned char byte) {
        return ((byte << 1) | (byte >> 7)) ^ 0x63;
    }
    
    unsigned char invSubByte(unsigned char byte) {
        byte ^= 0x63;
        return ((byte >> 1) | (byte << 7));
    }
    
    void shiftRows(std::vector<unsigned char>& state) {
        for (int row = 0; row < 4; ++row) {
            for (int col = 0; col < row; ++col) {
                std::rotate(state.begin() + row * 4, 
                           state.begin() + row * 4 + 1, 
                           state.begin() + row * 4 + 4);
            }
        }
    }
    
    // Обратный сдвиг строк (InvShiftRows)
    void invShiftRows(std::vector<unsigned char>& state) {
        for (int row = 0; row < 4; ++row) {
            for (int col = 0; col < row; ++col) {
                std::rotate(state.begin() + row * 4,
                           state.begin() + row * 4 + 3,
                           state.begin() + row * 4 + 4);
            }
        }
    }
    
    void addRoundKey(std::vector<unsigned char>& state, const std::vector<unsigned char>& round_key, int round) {
        for (int i = 0; i < 16; ++i) {
            state[i] ^= round_key[round * 16 + i];
        }
    }

public:
    SimpleAES(const std::vector<unsigned char>& aes_key) : key(aes_key) {
        if (key.size() < 16) {
            key.resize(16, 0);
        } else if (key.size() > 16) {
            key.resize(16);
        }
    }

    // Шифрование блока данных
    std::vector<unsigned char> encrypt(const std::string& plaintext) {
        std::vector<unsigned char> plain_bytes(plaintext.begin(), plaintext.end());
        
        // Добавляем padding (PKCS#7)
        size_t padding_len = 16 - (plain_bytes.size() % 16);
        for (size_t i = 0; i < padding_len; ++i) {
            plain_bytes.push_back(static_cast<unsigned char>(padding_len));
        }
        
        std::vector<unsigned char> ciphertext;
        std::vector<unsigned char> expanded_key;
        expandKey(expanded_key);
        
        for (size_t block_start = 0; block_start < plain_bytes.size(); block_start += 16) {
            std::vector<unsigned char> state(16);
            
            for (int i = 0; i < 16; ++i) {
                if (block_start + i < plain_bytes.size()) {
                    state[i] = plain_bytes[block_start + i];
                }
            }
            
            addRoundKey(state, expanded_key, 0);
            
            for (int round = 1; round <= 10; ++round) {
                for (int i = 0; i < 16; ++i) {
                    state[i] = subByte(state[i]);
                }
                shiftRows(state);
                addRoundKey(state, expanded_key, round);
            }
            ciphertext.insert(ciphertext.end(), state.begin(), state.end());
        }
        
        return ciphertext;
    }

    // Дешифрование данных
    std::string decrypt(const std::vector<unsigned char>& ciphertext) {
        std::vector<unsigned char> plain_bytes;
        std::vector<unsigned char> expanded_key;
        expandKey(expanded_key);
        
        for (size_t block_start = 0; block_start < ciphertext.size(); block_start += 16) {
            std::vector<unsigned char> state(16);
            
            for (int i = 0; i < 16; ++i) {
                if (block_start + i < ciphertext.size()) {
                    state[i] = ciphertext[block_start + i];
                }
            }
            
            for (int round = 10; round >= 1; --round) {
                addRoundKey(state, expanded_key, round);
                
                invShiftRows(state);
                
                for (int i = 0; i < 16; ++i) {
                    state[i] = invSubByte(state[i]);
                }
            }
            
            addRoundKey(state, expanded_key, 0);
            plain_bytes.insert(plain_bytes.end(), state.begin(), state.end());
        }
        
        // Удаляем padding
        if (!plain_bytes.empty()) {
            size_t padding_len = plain_bytes.back();
            if (padding_len <= 16) {
                plain_bytes.resize(plain_bytes.size() - padding_len);
            }
        }
        
        return std::string(plain_bytes.begin(), plain_bytes.end());
    }
};

class DiffieHellman {
private:
    uint64_t private_key;
    uint64_t public_key;
    uint64_t shared_secret;
    
    // Большие простые числа для протокола
    static constexpr uint64_t PRIME = 18446744073709551557ULL;
    static constexpr uint64_t GENERATOR = 5;

public:
    DiffieHellman() {
        generatePrivateKey();
    }

    // Генерация случайного приватного ключа
    void generatePrivateKey() {
        std::random_device rd;
        std::mt19937_64 gen(rd());
        std::uniform_int_distribution<uint64_t> dis(2, PRIME - 2);
        private_key = dis(gen);
        
        // Вычисление публичного ключа: g^a mod p
        public_key = modPow(GENERATOR, private_key, PRIME);
    }

    uint64_t modPow(uint64_t base, uint64_t exponent, uint64_t mod) {
        uint64_t result = 1;
        base = base % mod;
        
        while (exponent > 0) {
            if (exponent & 1) {
                result = (result * base) % mod;
            }
            exponent = exponent >> 1;
            base = (base * base) % mod;
        }
        return result;
    }

    // Вычисление общего секрета
    void computeSharedSecret(uint64_t other_public_key) {
        shared_secret = modPow(other_public_key, private_key, PRIME);
    }

    uint64_t getPublicKey() const { return public_key; }
    uint64_t getSharedSecret() const { return shared_secret; }
    uint64_t getPrivateKey() const { return private_key; }

    // Преобразование общего секрета в ключ для AES
    std::vector<unsigned char> getAESKey() const {
        std::vector<unsigned char> key(16); // 128 бит = 16 байт
        uint64_t secret = shared_secret;
        
        for (size_t i = 0; i < 16; ++i) {
            key[i] = (secret >> (i * 8)) & 0xFF;
            if (i >= sizeof(uint64_t)) {
                key[i] = key[i % sizeof(uint64_t)] ^ static_cast<unsigned char>(i);
            }
        }
        return key;
    }
};

void printHex(const std::string& label, const std::vector<unsigned char>& data) {
    std::cout << label << ": ";
    for (unsigned char byte : data) {
        std::cout << std::hex << std::setw(2) << std::setfill('0') 
                  << static_cast<int>(byte) << " ";
    }
    std::cout << std::dec << std::endl;
}

int main() {
    std::cout << "=== ДЕМОНСТРАЦИЯ ПРОТОКОЛА ДИФФИ-ХЕЛЛМАНА ===\n" << std::endl;

    // Создание участников протокола (Участник A и Участник B)
    DiffieHellman participant_a;
    DiffieHellman participant_b;

    std::cout << "1. ГЕНЕРАЦИЯ КЛЮЧЕЙ:" << std::endl;
    std::cout << "Приватный ключ участника A: " 
              << participant_a.getPrivateKey() << std::endl;
    std::cout << "Приватный ключ участника B: " 
              << participant_b.getPrivateKey() << std::endl;
    std::cout << std::endl;

    std::cout << "2. ОБМЕН ПУБЛИЧНЫМИ КЛЮЧАМИ:" << std::endl;
    std::cout << "Публичный ключ участника A: " 
              << participant_a.getPublicKey() << std::endl;
    std::cout << "Публичный ключ участника B: " 
              << participant_b.getPublicKey() << std::endl;
    std::cout << std::endl;

    // Вычисление общего секрета
    participant_a.computeSharedSecret(participant_b.getPublicKey());
    participant_b.computeSharedSecret(participant_a.getPublicKey());

    std::cout << "3. ВЫЧИСЛЕНИЕ ОБЩЕГО СЕКРЕТА:" << std::endl;
    std::cout << "Общий секрет участника A: " << participant_a.getSharedSecret() << std::endl;
    std::cout << "Общий секрет участника B: " << participant_b.getSharedSecret() << std::endl;
    std::cout << "Секреты совпадают: " 
              << (participant_a.getSharedSecret() == participant_b.getSharedSecret() ? "ДА" : "НЕТ") 
              << std::endl;
    std::cout << std::endl;

    // Генерация AES ключей из общего секрета
    auto aes_key_a = participant_a.getAESKey();
    auto aes_key_b = participant_b.getAESKey();

    std::cout << "4. ГЕНЕРАЦИЯ AES КЛЮЧЕЙ:" << std::endl;
    printHex("AES ключ участника A", aes_key_a);
    printHex("AES ключ участника B", aes_key_b);
    std::cout << "Ключи совпадают: " 
              << (aes_key_a == aes_key_b ? "ДА" : "НЕТ") 
              << std::endl;
    std::cout << std::endl;

    std::cout << "5. ДЕМОНСТРАЦИЯ ШИФРОВАНИЯ:" << std::endl;
    
    std::string secret_message = "В лесу родилась Елочка! Она там росла?";
    std::cout << "Исходное сообщение: " << secret_message << std::endl;

    // Участник A шифрует сообщение
    SimpleAES encryptor_a(aes_key_a);
    auto encrypted = encryptor_a.encrypt(secret_message);
    printHex("Зашифрованное сообщение", encrypted);

    // Участник B дешифрует сообщение
    SimpleAES encryptor_b(aes_key_b);
    std::string decrypted = encryptor_b.decrypt(encrypted);
    std::cout << "Расшифрованное сообщение: " << decrypted << std::endl;
    std::cout << "Сообщение корректно расшифровано: " 
              << (secret_message == decrypted ? "ДА" : "НЕТ") 
              << std::endl;

    return 0;
}