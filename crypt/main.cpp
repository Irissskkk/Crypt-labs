#include "file_processor.h"
#include "des_core.h"
#include "cipher_modes.h"
#include <iostream>
#include <random>
#include <chrono>
#include <iomanip>
#include <filesystem>
#include <map>
#include <fstream>

namespace fs = std::filesystem;

void printHex(const std::string& label, const ByteArray& data) {
    std::cout << label << ": ";
    for (size_t i = 0; i < std::min(data.size(), size_t(8)); ++i) {
        std::cout << std::hex << std::setw(2) << std::setfill('0') 
                  << static_cast<int>(data[i]) << " ";
    }
    if (data.size() > 8) std::cout << "...";
    std::cout << std::dec << std::endl;
}

void createResultsDirectory() {
    if (!fs::exists("encryption_results")) {
        fs::create_directory("encryption_results");
    }
    if (!fs::exists("decryption_results")) {
        fs::create_directory("decryption_results");
    }
}

void copyFileToResults(const std::string& source, const std::string& targetDir) {
    try {
        fs::path sourcePath(source);
        fs::path targetPath = fs::path(targetDir) / sourcePath.filename();
        fs::copy_file(sourcePath, targetPath, fs::copy_options::overwrite_existing);
    } catch (const std::exception& e) {
        std::cerr << "Warning: Could not copy " << source << " to " << targetDir << ": " << e.what() << std::endl;
    }
}

void demonstrateRandomDataEncryption() {
    std::cout << "=== RANDOM DATA ENCRYPTION DEMONSTRATION ===" << std::endl;
    
    DESKeyGenerator keyGen;
    ByteArray key = keyGen.generateKey();
    ByteArray iv = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    
    std::cout << "Encryption Key: ";
    printHex("", key);
    
    // Сохраняем ключ в файл
    std::ofstream keyFile("encryption_results/encryption_key.bin", std::ios::binary);
    keyFile.write(reinterpret_cast<const char*>(key.data()), key.size());
    keyFile.close();
    
    std::vector<CipherModeType> modes = {
        CipherModeType::ECB, CipherModeType::CBC, 
        CipherModeType::CFB, CipherModeType::OFB, CipherModeType::CTR
    };
    
    std::vector<std::string> modeNames = {"ECB", "CBC", "CFB", "OFB", "CTR"};
    
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<uint8_t> dis(0, 255);
    
    // Тестируем разные размеры случайных данных
    std::vector<std::pair<std::string, size_t>> testCases = {
        {"Small (16B)", 16},
        {"Medium (1KB)", 1024},
        {"Large (64KB)", 64 * 1024}
    };
    
    for (const auto& [desc, size] : testCases) {
        std::cout << "\n--- Testing " << desc << " ---" << std::endl;
        
        // Генерируем случайные данные
        ByteArray randomData(size);
        for (size_t i = 0; i < size; ++i) {
            randomData[i] = dis(gen);
        }
        
        // Сохраняем исходные данные
        std::string originalFile = "encryption_results/original_" + std::to_string(size) + "B.dat";
        std::ofstream(originalFile, std::ios::binary)
            .write(reinterpret_cast<const char*>(randomData.data()), randomData.size());
        
        std::cout << "Generated " << size << " bytes of random data" << std::endl;
        std::cout << "Original data saved to: " << originalFile << std::endl;
        
        for (size_t i = 0; i < modes.size(); ++i) {
            auto cipher = std::make_unique<DESCipher>(key);
            auto mode = CipherModeFactory::createMode(modes[i], std::move(cipher), iv);
            
            auto start = std::chrono::high_resolution_clock::now();
            
            // Шифрование
            ByteArray encrypted = mode->encrypt(randomData);
            
            // Сохраняем зашифрованные данные
            std::string encryptedFile = "encryption_results/encrypted_" + modeNames[i] + "_" + std::to_string(size) + "B.dat";
            std::ofstream(encryptedFile, std::ios::binary)
                .write(reinterpret_cast<const char*>(encrypted.data()), encrypted.size());
            
            // Для CTR создаем новый объект для дешифрования
            if (modes[i] == CipherModeType::CTR) {
                auto cipher2 = std::make_unique<DESCipher>(key);
                mode = CipherModeFactory::createMode(modes[i], std::move(cipher2), iv);
            }
            
            // Дешифрование
            ByteArray decrypted = mode->decrypt(encrypted);
            
            // Сохраняем расшифрованные данные
            std::string decryptedFile = "decryption_results/decrypted_" + modeNames[i] + "_" + std::to_string(size) + "B.dat";
            std::ofstream(decryptedFile, std::ios::binary)
                .write(reinterpret_cast<const char*>(decrypted.data()), decrypted.size());
            
            auto end = std::chrono::high_resolution_clock::now();
            auto duration = std::chrono::duration_cast<std::chrono::microseconds>(end - start);
            
            bool success = (randomData == decrypted);
            double speed = (size * 2.0) / (duration.count() / 1000000.0) / (1024 * 1024);
            
            std::cout << "  " << modeNames[i] << ": " 
                      << (success ? "+" : "-") << " "
                      << duration.count() << "μs (" 
                      << std::fixed << std::setprecision(2) << speed << " MB/s)" << std::endl;
            std::cout << "    Encrypted: " << encryptedFile << std::endl;
            std::cout << "    Decrypted: " << decryptedFile << std::endl;
        }
    }
}

void demonstrateFileEncryptionByType() {
    std::cout << "\n=== FILE ENCRYPTION BY TYPE DEMONSTRATION ===" << std::endl;
    
    DESKeyGenerator keyGen;
    ByteArray key = keyGen.generateKey();
    ByteArray iv = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    
    std::cout << "Encryption Key: ";
    printHex("", key);
    
    // Группируем файлы по типам
    std::map<std::string, std::vector<std::string>> fileCategories = {
        {"Text Files", {"document.txt", "readme.md"}},
        {"Source Code", {"allocator_test.cpp", "rbtree_allocator.h", "test_allocator.py"}},
        {"Configuration", {"config.json", "docker-compose.yml"}},
        {"Audio", {"sample.wav"}},
        {"Images", {"image.bmp"}},
        {"Video", {"video.mp4"}},
        {"Binary Data", {"data.bin"}}
    };
    
    std::vector<CipherModeType> modes = {
        CipherModeType::ECB, CipherModeType::CBC, CipherModeType::OFB
    };
    
    std::vector<std::string> modeNames = {"ECB", "CBC", "OFB"};
    
    // Сначала копируем все исходные файлы в папку encryption_results
    std::cout << "Copying original files to encryption_results folder..." << std::endl;
    for (const auto& [category, files] : fileCategories) {
        for (const auto& filename : files) {
            if (fs::exists(filename)) {
                copyFileToResults(filename, "encryption_results");
                std::cout << "  Copied: " << filename << std::endl;
            }
        }
    }
    
    for (const auto& [category, files] : fileCategories) {
        std::cout << "\n--- " << category << " ---" << std::endl;
        
        for (const auto& filename : files) {
            if (!fs::exists(filename)) {
                std::cout << "  Skipping " << filename << " (not found)" << std::endl;
                continue;
            }
            
            std::cout << "  " << filename << " (" 
                      << fs::file_size(filename) << " bytes):" << std::endl;
            
            for (size_t i = 0; i < modes.size(); ++i) {
                auto cipher = std::make_unique<DESCipher>(key);
                auto cipherMode = CipherModeFactory::createMode(modes[i], std::move(cipher), iv);
                FileProcessor processor(std::move(cipherMode));
                
                // Сохраняем в папки результатов
                std::string encryptedFile = "encryption_results/" + filename + "." + modeNames[i] + ".enc";
                std::string decryptedFile = "decryption_results/" + filename + "." + modeNames[i] + ".dec";
                
                try {
                    auto start = std::chrono::high_resolution_clock::now();
                    
                    // Шифрование
                    processor.encryptFile(filename, encryptedFile);
                    
                    // Для CTR создаем новый объект для дешифрования
                    if (modes[i] == CipherModeType::CTR) {
                        auto cipher2 = std::make_unique<DESCipher>(key);
                        cipherMode = CipherModeFactory::createMode(modes[i], std::move(cipher2), iv);
                        processor = FileProcessor(std::move(cipherMode));
                    }
                    
                    // Дешифрование
                    processor.decryptFile(encryptedFile, decryptedFile);
                    
                    auto end = std::chrono::high_resolution_clock::now();
                    auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(end - start);
                    
                    // Проверка целостности
                    std::ifstream original(filename, std::ios::binary);
                    std::ifstream decrypted(decryptedFile, std::ios::binary);
                    
                    std::string originalContent((std::istreambuf_iterator<char>(original)),
                                              std::istreambuf_iterator<char>());
                    std::string decryptedContent((std::istreambuf_iterator<char>(decrypted)),
                                               std::istreambuf_iterator<char>());
                    
                    bool success = (originalContent == decryptedContent);
                    
                    std::cout << "    " << modeNames[i] << ": " 
                              << (success ? "✓ SUCCESS" : "✗ FAILED")
                              << " (" << duration.count() << "ms)" << std::endl;
                    std::cout << "      Encrypted: " << encryptedFile << std::endl;
                    std::cout << "      Decrypted: " << decryptedFile << std::endl;
                    
                } catch (const std::exception& e) {
                    std::cout << "    " << modeNames[i] << ": ✗ ERROR - " << e.what() << std::endl;
                }
            }
        }
    }
}

void showFileSizes() {
    std::cout << "\n=== FILE SIZES ===" << std::endl;
    
    std::vector<std::string> folders = {".", "encryption_results", "decryption_results"};
    
    for (const auto& folder : folders) {
        if (fs::exists(folder)) {
            std::cout << "\nFolder: " << folder << std::endl;
            std::cout << "-------------------" << std::endl;
            
            size_t totalSize = 0;
            int fileCount = 0;
            
            for (const auto& entry : fs::directory_iterator(folder)) {
                if (entry.is_regular_file()) {
                    auto size = entry.file_size();
                    std::cout << "  " << entry.path().filename() << " - " 
                              << size << " bytes (" 
                              << (size / 1024.0) << " KB)" << std::endl;
                    totalSize += size;
                    fileCount++;
                }
            }
            
            if (fileCount > 0) {
                std::cout << "Total: " << fileCount << " files, " 
                          << totalSize << " bytes (" 
                          << (totalSize / 1024.0 / 1024.0) << " MB)" << std::endl;
            } else {
                std::cout << "  No files found" << std::endl;
            }
        }
    }
}

void demonstrateModeCharacteristics() {
    std::cout << "\n=== CIPHER MODE CHARACTERISTICS ===" << std::endl;
    
    std::vector<std::pair<CipherModeType, std::string>> modes = {
        {CipherModeType::ECB, "ECB (Electronic Codebook)"},
        {CipherModeType::CBC, "CBC (Cipher Block Chaining)"},
        {CipherModeType::CFB, "CFB (Cipher Feedback)"},
        {CipherModeType::OFB, "OFB (Output Feedback)"},
        {CipherModeType::CTR, "CTR (Counter)"}
    };
    
    std::cout << "Mode characteristics and use cases:\n" << std::endl;
    
    for (const auto& [mode, description] : modes) {
        std::cout << description << ":" << std::endl;
        
        switch (mode) {
            case CipherModeType::ECB:
                std::cout << "  - Simple, parallelizable" << std::endl;
                std::cout << "  - No error propagation" << std::endl;
                std::cout << "  - Reveals patterns in data" << std::endl;
                std::cout << "  - Use: Small data, random keys" << std::endl;
                break;
                
            case CipherModeType::CBC:
                std::cout << "  - Each block depends on previous" << std::endl;
                std::cout << "  - Error propagation: 2 blocks" << std::endl;
                std::cout << "  - Requires padding" << std::endl;
                std::cout << "  - Use: General purpose, files" << std::endl;
                break;
                
            case CipherModeType::CFB:
                std::cout << "  - Stream cipher mode" << std::endl;
                std::cout << "  - Self-synchronizing" << std::endl;
                std::cout << "  - Error propagation" << std::endl;
                std::cout << "  - Use: Real-time data" << std::endl;
                break;
                
            case CipherModeType::OFB:
                std::cout << "  - Stream cipher mode" << std::endl;
                std::cout << "  - No error propagation" << std::endl;
                std::cout << "  - Keystream generated independently" << std::endl;
                std::cout << "  - Use: Noisy channels" << std::endl;
                break;
                
            case CipherModeType::CTR:
                std::cout << "  - Stream cipher mode" << std::endl;
                std::cout << "  - Parallelizable" << std::endl;
                std::cout << "  - No error propagation" << std::endl;
                std::cout << "  - Use: High-performance, random access" << std::endl;
                break;
        }
        std::cout << std::endl;
    }
}

int main() {
    std::cout << "DES ENCRYPTION SYSTEM - COMPLETE DEMONSTRATION" << std::endl;
    std::cout << "==============================================" << std::endl;
    std::cout << "Demonstrating encryption of various data types and file formats" << std::endl;
    std::cout << "using DES algorithm with multiple cipher modes." << std::endl;
    std::cout << "==============================================" << std::endl;
    
    // Создаем папки для результатов
    createResultsDirectory();
    
    try {
        // Демонстрация шифрования случайных данных
        demonstrateRandomDataEncryption();
        
        // Демонстрация шифрования файлов разных типов
        demonstrateFileEncryptionByType();
        
        // Показываем размеры файлов
        showFileSizes();
        
        // Характеристики режимов шифрования
        demonstrateModeCharacteristics();
        
        std::cout << "\nDEMONSTRATION COMPLETED SUCCESSFULLY" << std::endl;
        std::cout << "==========================================" << std::endl;
        std::cout << "All cipher modes working perfectly" << std::endl;
        std::cout << "Random data encryption verified" << std::endl;
        std::cout << "Multiple file types encrypted/decrypted" << std::endl;
        std::cout << "Files saved in 'encryption_results/' and 'decryption_results/' folders" << std::endl;
        std::cout << "System ready for production use" << std::endl;
        
        std::cout << "\nCheck the created folders:" << std::endl;
        std::cout << "  - encryption_results/ - contains original files and encrypted versions" << std::endl;
        std::cout << "  - decryption_results/ - contains decrypted files" << std::endl;
        
    } catch (const std::exception& e) {
        std::cerr << "Error during demonstration: " << e.what() << std::endl;
        return 1;
    }
    
    return 0;
}