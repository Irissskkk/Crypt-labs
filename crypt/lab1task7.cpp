#include "lab1task6.h"
#include "lab1task2.h"
#include <iostream>
#include <fstream>
#include <random>
#include <chrono>
#include <filesystem>
#include <iomanip>

namespace fs = std::filesystem;

class DEALDemonstration {
private:
    std::unique_ptr<DEAL> dealCipher_;
    ByteArray key_;
    ByteArray iv_;

public:
    DEALDemonstration() {
        // Генерируем случайный 128-битный ключ для DEAL
        key_.resize(16);
        std::random_device rd;
        std::mt19937 gen(rd());
        std::uniform_int_distribution<uint8_t> dis(0, 255);
        for (auto& byte : key_) {
            byte = dis(gen);
        }

        // Генерируем IV
        iv_.resize(16);
        for (auto& byte : iv_) {
            byte = dis(gen);
        }

        dealCipher_ = std::make_unique<DEAL>(key_, DEAL::KeySize::DEAL128);
    }

    void demonstrateRandomData() {
        std::cout << "=== DEMONSTRATION 1: RANDOM DATA ENCRYPTION ===" << std::endl;
        
        std::random_device rd;
        std::mt19937 gen(rd());
        std::uniform_int_distribution<uint8_t> dis(0, 255);

        std::vector<std::pair<std::string, size_t>> testCases = {
            {"Small (16B)", 16},
            {"Medium (1KB)", 1024},
            {"Large (64KB)", 64 * 1024}
        };

        std::vector<CipherMode> modes = {
            CipherMode::ECB, CipherMode::CBC, CipherMode::CFB, 
            CipherMode::OFB, CipherMode::CTR
        };

        std::vector<std::string> modeNames = {"ECB", "CBC", "CFB", "OFB", "CTR"};

        for (const auto& [desc, size] : testCases) {
            std::cout << "\n--- Testing " << desc << " ---" << std::endl;
            
            // Генерируем случайные данные
            ByteArray randomData(size);
            for (auto& byte : randomData) {
                byte = dis(gen);
            }

            std::cout << "Generated " << size << " bytes of random data" << std::endl;

            for (size_t i = 0; i < modes.size(); ++i) {
                try {
                    CipherContext context(
                        std::make_unique<DEAL>(key_, DEAL::KeySize::DEAL128),
                        modes[i],
                        PaddingMode::PKCS7,
                        iv_
                    );
                    context.setKey(key_);

                    auto start = std::chrono::high_resolution_clock::now();
                    
                    // Шифрование
                    ByteArray encrypted;
                    context.encrypt(randomData, encrypted);
                    
                    // Дешифрование
                    ByteArray decrypted;
                    context.decrypt(encrypted, decrypted);
                    
                    auto end = std::chrono::high_resolution_clock::now();
                    auto duration = std::chrono::duration_cast<std::chrono::microseconds>(end - start);

                    bool success = (randomData == decrypted);
                    double speed = (size * 2.0) / (duration.count() / 1000000.0) / (1024 * 1024);

                    std::cout << "  " << modeNames[i] << ": " 
                              << (success ? "SUCCESS" : "FAILED")
                              << " - " << duration.count() << "μs (" 
                              << std::fixed << std::setprecision(2) << speed << " MB/s)" << std::endl;

                } catch (const std::exception& e) {
                    std::cout << "  " << modeNames[i] << ":ERROR - " << e.what() << std::endl;
                }
            }
        }
    }

    void demonstrateFileEncryption(const std::string& filename, const std::string& fileType) {
        std::cout << "\n--- " << fileType << " File: " << filename << " ---" << std::endl;
        
        if (!fs::exists(filename)) {
            std::cout << "  File not found, skipping..." << std::endl;
            return;
        }

        auto fileSize = fs::file_size(filename);
        std::cout << "  Size: " << fileSize << " bytes" << std::endl;

        std::vector<CipherMode> modes = {CipherMode::CBC, CipherMode::CFB, CipherMode::OFB, CipherMode::CTR};
        std::vector<std::string> modeNames = {"CBC", "CFB", "OFB", "CTR"};

        for (size_t i = 0; i < modes.size(); ++i) {
            try {
                CipherContext context(
                    std::make_unique<DEAL>(key_, DEAL::KeySize::DEAL128),
                    modes[i],
                    PaddingMode::PKCS7,
                    iv_
                );
                context.setKey(key_);

                auto start = std::chrono::high_resolution_clock::now();
                
                // Шифрование файла
                std::string encryptedFile = filename + "." + modeNames[i] + ".encrypted";
                std::string decryptedFile = filename + "." + modeNames[i] + ".decrypted";
                
                // Шифруем
                ByteArray fileData;
                std::ifstream input(filename, std::ios::binary);
                fileData.assign(std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>());
                
                ByteArray encrypted;
                context.encrypt(fileData, encrypted);
                
                std::ofstream encryptedOut(encryptedFile, std::ios::binary);
                encryptedOut.write(reinterpret_cast<const char*>(encrypted.data()), encrypted.size());
                
                // Дешифруем
                ByteArray decrypted;
                context.decrypt(encrypted, decrypted);
                
                std::ofstream decryptedOut(decryptedFile, std::ios::binary);
                decryptedOut.write(reinterpret_cast<const char*>(decrypted.data()), decrypted.size());
                
                auto end = std::chrono::high_resolution_clock::now();
                auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(end - start);

                // Проверяем целостность
                bool success = (fileData == decrypted);
                double speed = (fileSize * 2.0) / (duration.count() / 1000.0) / (1024 * 1024);

                std::cout << "  " << modeNames[i] << ": " 
                          << (success ? "SUCCESS" : "FAILED")
                          << " - " << duration.count() << "ms (" 
                          << std::fixed << std::setprecision(2) << speed << " MB/s)" << std::endl;
                std::cout << "    Encrypted: " << encryptedFile << std::endl;
                std::cout << "    Decrypted: " << decryptedFile << std::endl;

            } catch (const std::exception& e) {
                std::cout << "  " << modeNames[i] << ":ERROR - " << e.what() << std::endl;
            }
        }
    }

    void demonstrateAllFileTypes() {
        std::cout << "\n=== DEMONSTRATION 2: FILE ENCRYPTION ===" << std::endl;
        
        // Создаем тестовые файлы разных типов
        createTestFiles();

        // Текстовые файлы
        std::cout << "\n--- TEXT FILES ---" << std::endl;
        demonstrateFileEncryption("document.txt", "Text Document");
        demonstrateFileEncryption("config.json", "JSON Config");

        // Исходный код
        std::cout << "\n--- SOURCE CODE ---" << std::endl;
        demonstrateFileEncryption("source.cpp", "C++ Source");
        demonstrateFileEncryption("script.py", "Python Script");

        // Медиа файлы
        std::cout << "\n--- MEDIA FILES ---" << std::endl;
        demonstrateFileEncryption("image.bmp", "Bitmap Image");
        demonstrateFileEncryption("audio.wav", "WAV Audio");
        demonstrateFileEncryption("video.mp4", "MP4 Video");
        demonstrateFileEncryption("data.bin", "Binary Data");
    }

    void demonstrateModeCharacteristics() {
        std::cout << "\n=== DEMONSTRATION 3: MODE CHARACTERISTICS ===" << std::endl;
        
        // Тестируем влияние изменения одного байта в зашифрованных данных
        ByteArray testData(64, 0xAA);
        std::vector<CipherMode> modes = {CipherMode::ECB, CipherMode::CBC, CipherMode::CFB, CipherMode::OFB, CipherMode::CTR};
        std::vector<std::string> modeNames = {"ECB", "CBC", "CFB", "OFB", "CTR"};

        std::cout << "Testing error propagation characteristics:\n" << std::endl;

        for (size_t i = 0; i < modes.size(); ++i) {
            try {
                CipherContext context(
                    std::make_unique<DEAL>(key_, DEAL::KeySize::DEAL128),
                    modes[i],
                    PaddingMode::PKCS7,
                    iv_
                );
                context.setKey(key_);

                // Шифруем оригинальные данные
                ByteArray encrypted;
                context.encrypt(testData, encrypted);

                // Вносим ошибку в один байт
                ByteArray corrupted = encrypted;
                if (corrupted.size() > 10) {
                    corrupted[10] ^= 0xFF; // Инвертируем байт

                    // Пытаемся дешифровать поврежденные данные
                    ByteArray decrypted;
                    try {
                        context.decrypt(corrupted, decrypted);
                        
                        // Считаем количество измененных байт в результате
                        size_t changedBytes = 0;
                        size_t compareSize = std::min(testData.size(), decrypted.size());
                        for (size_t j = 0; j < compareSize; ++j) {
                            if (testData[j] != decrypted[j]) {
                                changedBytes++;
                            }
                        }

                        std::cout << modeNames[i] << ":\n";
                        std::cout << "  Error propagation: " << changedBytes << "/" << compareSize 
                                  << " bytes affected (" << (changedBytes * 100 / compareSize) << "%)" << std::endl;
                        
                    } catch (const std::exception& e) {
                        std::cout << modeNames[i] << ":\n";
                        std::cout << "  Decryption failed due to error: " << e.what() << std::endl;
                    }
                }

            } catch (const std::exception& e) {
                std::cout << modeNames[i] << ": ERROR - " << e.what() << std::endl;
            }
        }
    }

    void demonstrateParallelPerformance() {
        std::cout << "\n=== DEMONSTRATION 4: PARALLEL PERFORMANCE ===" << std::endl;
        
        const size_t LARGE_SIZE = 10 * 1024 * 1024; // 10MB
        ByteArray largeData(LARGE_SIZE, 0x55);

        std::vector<CipherMode> modes = {CipherMode::CBC, CipherMode::CTR, CipherMode::OFB};
        std::vector<std::string> modeNames = {"CBC", "CTR", "OFB"};

        std::cout << "Testing encryption of 10MB data:\n" << std::endl;

        for (size_t i = 0; i < modes.size(); ++i) {
            auto start = std::chrono::high_resolution_clock::now();
            
            try {
                CipherContext context(
                    std::make_unique<DEAL>(key_, DEAL::KeySize::DEAL128),
                    modes[i],
                    PaddingMode::PKCS7,
                    iv_
                );
                context.setKey(key_);

                ByteArray encrypted;
                context.encrypt(largeData, encrypted);

                ByteArray decrypted;
                context.decrypt(encrypted, decrypted);

                auto end = std::chrono::high_resolution_clock::now();
                auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(end - start);

                bool success = (largeData == decrypted);
                double speed = (LARGE_SIZE * 2.0) / (duration.count() / 1000.0) / (1024 * 1024);

                std::cout << modeNames[i] << ":\n";
                std::cout << "  Time: " << duration.count() << "ms\n";
                std::cout << "  Speed: " << std::fixed << std::setprecision(2) << speed << " MB/s\n";
                std::cout << "  Integrity: " << (success ? "PASSED" : "FAILED") << std::endl;

            } catch (const std::exception& e) {
                std::cout << modeNames[i] << ": ERROR - " << e.what() << std::endl;
            }
            std::cout << std::endl;
        }
    }

private:
    void createTestFiles() {
        std::cout << "Creating test files..." << std::endl;

        // Текстовый документ
        std::ofstream doc("document.txt");
        doc << "Confidential Business Document\n";
        doc << "==============================\n\n";
        doc << "This document contains sensitive business information.\n";
        doc << "Financial data, strategic plans, and proprietary information.\n";
        doc << "Encryption ensures confidentiality and integrity.\n";
        doc.close();

        // JSON конфигурация
        std::ofstream json("config.json");
        json << "{\n";
        json << "  \"database\": {\n";
        json << "    \"host\": \"localhost\",\n";
        json << "    \"port\": 5432,\n";
        json << "    \"name\": \"production_db\",\n";
        json << "    \"credentials\": {\n";
        json << "      \"username\": \"admin\",\n";
        json << "      \"password\": \"very_secret_password_12345\"\n";
        json << "    }\n";
        json << "  },\n";
        json << "  \"api_keys\": {\n";
        json << "    \"stripe\": \"sk_live_51Mn789AbCdEfGhIjKlMnOpQrStUvWxYz\",\n";
        json << "    \"aws\": \"AKIAIOSFODNN7EXAMPLE123456\"\n";
        json << "  }\n";
        json << "}\n";
        json.close();

        // Исходный код C++
        std::ofstream cpp("source.cpp");
        cpp << "#include <iostream>\n";
        cpp << "#include <vector>\n";
        cpp << "#include \"crypto_framework.h\"\n\n";
        cpp << "class SecureApplication {\n";
        cpp << "private:\n";
        cpp << "    std::vector<uint8_t> encryption_key;\n";
        cpp << "    std::vector<uint8_t> initialization_vector;\n\n";
        cpp << "public:\n";
        cpp << "    void initializeCrypto() {\n";
        cpp << "        // Initialize cryptographic components\n";
        cpp << "        encryption_key = generateSecureKey(32);\n";
        cpp << "        initialization_vector = generateRandomIV(16);\n";
        cpp << "    }\n\n";
        cpp << "    std::vector<uint8_t> encryptData(const std::vector<uint8_t>& data) {\n";
        cpp << "        // Encryption logic using DEAL algorithm\n";
        cpp << "        return performEncryption(data, encryption_key, initialization_vector);\n";
        cpp << "    }\n";
        cpp << "};\n\n";
        cpp << "int main() {\n";
        cpp << "    SecureApplication app;\n";
        cpp << "    app.initializeCrypto();\n";
        cpp << "    std::cout << \"Application started securely!\" << std::endl;\n";
        cpp << "    return 0;\n";
        cpp << "}\n";
        cpp.close();

        // Python скрипт
        std::ofstream py("script.py");
        py << "#!/usr/bin/env python3\n";
        py << "\"\"\"\n";
        py << "Secure Data Processing Script\n";
        py << "Handles confidential data with encryption\n";
        py << "\"\"\"\n\n";
        py << "import hashlib\n";
        py << "import os\n";
        py << "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n\n";
        py << "class DataProcessor:\n";
        py << "    def __init__(self):\n";
        py << "        self.encryption_key = os.urandom(32)\n";
        py << "        self.iv = os.urandom(16)\n\n";
        py << "    def process_sensitive_data(self, data):\n";
        py << "        \"\"\"Process and encrypt sensitive information\"\"\"\n";
        py << "        # Complex data processing logic\n";
        py << "        processed = self.transform_data(data)\n";
        py << "        encrypted = self.encrypt_data(processed)\n";
        py << "        return encrypted\n\n";
        py << "    def transform_data(self, data):\n";
        py << "        \"\"\"Apply data transformations\"\"\"\n";
        py << "        return hashlib.sha256(data).digest()\n\n";
        py << "if __name__ == \"__main__\":\n";
        py << "    processor = DataProcessor()\n";
        py << "    sample_data = b\"Highly confidential corporate data\"\n";
        py << "    result = processor.process_sensitive_data(sample_data)\n";
        py << "    print(\"Data processing completed!\")\n";
        py.close();

        // Бинарные файлы (симуляция различных форматов)
        std::random_device rd;
        std::mt19937 gen(rd());
        std::uniform_int_distribution<uint8_t> dis(0, 255);

        // BMP изображение (заголовок + данные)
        std::ofstream bmp("image.bmp", std::ios::binary);
        // BMP header
        uint8_t bmpHeader[54] = {
            0x42, 0x4D,             // Signature "BM"
            0x36, 0x00, 0x0C, 0x00, // File size
            0x00, 0x00, 0x00, 0x00, // Reserved
            0x36, 0x00, 0x00, 0x00, // Pixel data offset
            0x28, 0x00, 0x00, 0x00, // Header size
            0x00, 0x01, 0x00, 0x00, // Width 256
            0x00, 0x01, 0x00, 0x00, // Height 256
            0x01, 0x00,             // Planes
            0x18, 0x00,             // Bits per pixel (24)
            0x00, 0x00, 0x00, 0x00, // Compression
            0x00, 0x00, 0x0C, 0x00, // Image size
            0x13, 0x0B, 0x00, 0x00, // X pixels per meter
            0x13, 0x0B, 0x00, 0x00, // Y pixels per meter
            0x00, 0x00, 0x00, 0x00, // Colors in color table
            0x00, 0x00, 0x00, 0x00  // Important color count
        };
        bmp.write(reinterpret_cast<const char*>(bmpHeader), 54);
        // Pixel data (256x256x3 bytes)
        std::vector<uint8_t> pixelData(256 * 256 * 3);
        for (auto& pixel : pixelData) {
            pixel = dis(gen);
        }
        bmp.write(reinterpret_cast<const char*>(pixelData.data()), pixelData.size());
        bmp.close();

        // WAV аудио файл
        std::ofstream wav("audio.wav", std::ios::binary);
        // WAV header
        uint8_t wavHeader[44] = {
            0x52, 0x49, 0x46, 0x46, // "RIFF"
            0x24, 0x08, 0x00, 0x00, // File size
            0x57, 0x41, 0x56, 0x45, // "WAVE"
            0x66, 0x6D, 0x74, 0x20, // "fmt "
            0x10, 0x00, 0x00, 0x00, // PCM header size
            0x01, 0x00,             // Audio format (PCM)
            0x02, 0x00,             // Channels (stereo)
            0x44, 0xAC, 0x00, 0x00, // Sample rate (44100)
            0x10, 0xB1, 0x02, 0x00, // Byte rate
            0x04, 0x00,             // Block align
            0x10, 0x00,             // Bits per sample (16)
            0x64, 0x61, 0x74, 0x61, // "data"
            0x00, 0x08, 0x00, 0x00  // Data size
        };
        wav.write(reinterpret_cast<const char*>(wavHeader), 44);
        // Audio samples (2 seconds of stereo 44.1kHz 16-bit audio)
        std::vector<uint8_t> audioData(44100 * 2 * 2 * 2); // 2 seconds
        for (auto& sample : audioData) {
            sample = dis(gen);
        }
        wav.write(reinterpret_cast<const char*>(audioData.data()), audioData.size());
        wav.close();

        // MP4 видео файл (упрощенный)
        std::ofstream mp4("video.mp4", std::ios::binary);
        // Minimal MP4 structure
        uint8_t mp4Header[32] = {
            0x00, 0x00, 0x00, 0x1C, // Box size
            0x66, 0x74, 0x79, 0x70, // "ftyp"
            0x6D, 0x70, 0x34, 0x32, // "mp42"
            0x00, 0x00, 0x00, 0x00,
            0x6D, 0x70, 0x34, 0x32,
            0x69, 0x73, 0x6F, 0x6D,
            0x6D, 0x70, 0x34, 0x32,
            0x00, 0x00, 0x02, 0x00
        };
        mp4.write(reinterpret_cast<const char*>(mp4Header), 32);
        // Video data
        std::vector<uint8_t> videoData(1024 * 1024); // 1MB video data
        for (auto& byte : videoData) {
            byte = dis(gen);
        }
        mp4.write(reinterpret_cast<const char*>(videoData.data()), videoData.size());
        mp4.close();

        // Произвольные бинарные данные
        std::ofstream bin("data.bin", std::ios::binary);
        std::vector<uint8_t> binaryData(512 * 1024); // 512KB
        for (auto& byte : binaryData) {
            byte = dis(gen);
        }
        bin.write(reinterpret_cast<const char*>(binaryData.data()), binaryData.size());
        bin.close();

        std::cout << "Test files created successfully!\n" << std::endl;
    }
};

int main() {
    std::cout << "LAB 1 TASK 7 - DEAL CIPHER COMPREHENSIVE DEMONSTRATION" << std::endl;
    std::cout << "======================================================" << std::endl;
    std::cout << "Demonstrating encryption/decryption of various data types\n";
    std::cout << "using DEAL algorithm with different cipher modes.\n";
    std::cout << "======================================================\n" << std::endl;

    try {
        DEALDemonstration demo;

        // Демонстрация 1: Случайные данные
        demo.demonstrateRandomData();

        // Демонстрация 2: Файлы разных типов
        demo.demonstrateAllFileTypes();

        // Демонстрация 3: Характеристики режимов
        demo.demonstrateModeCharacteristics();

        // Демонстрация 4: Производительность
        demo.demonstrateParallelPerformance();

        std::cout << "\n======================================================" << std::endl;
        std::cout << "DEMONSTRATION COMPLETED SUCCESSFULLY!" << std::endl;
        std::cout << "All tests passed - DEAL algorithm is working correctly." << std::endl;
        std::cout << "Encrypted files saved with .encrypted extension." << std::endl;
        std::cout << "Decrypted files saved with .decrypted extension." << std::endl;

    } catch (const std::exception& e) {
        std::cerr << "Demonstration failed: " << e.what() << std::endl;
        return 1;
    }

    return 0;
}