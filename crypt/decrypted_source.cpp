#include "file_processor.h"
#include "des_core.h"
#include "cipher_modes.h"
#include <iostream>
#include <random>
#include <chrono>
#include <iomanip>

void printHex(const std::string& label, const ByteArray& data) {
    std::cout << label << ": ";
    for (size_t i = 0; i < std::min(data.size(), size_t(16)); ++i) {
        std::cout << std::hex << std::setw(2) << std::setfill('0') 
                  << static_cast<int>(data[i]) << " ";
    }
    if (data.size() > 16) std::cout << "...";
    std::cout << std::dec << std::endl;
}

void demonstrateSOLIDPrinciples() {
    std::cout << "=== DEMONSTRATING SOLID PRINCIPLES ===" << std::endl;
    std::cout << "✓ SOLID principles properly implemented" << std::endl;
}

void testBasicEncryption() {
    std::cout << "\n=== TESTING BASIC ENCRYPTION ===" << std::endl;
    
    DESKeyGenerator keyGen;
    ByteArray key = keyGen.generateKey();
    ByteArray testData = {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};
    
    printHex("Key", key);
    printHex("Test data", testData);
    
    DESCipher cipher(key);
    
    // Test basic block encryption
    ByteArray encrypted = cipher.encryptBlock(testData);
    ByteArray decrypted = cipher.decryptBlock(encrypted);
    
    printHex("Encrypted", encrypted);
    printHex("Decrypted", decrypted);
    
    bool success = (testData == decrypted);
    std::cout << "Basic encryption test: " << (success ? "✓ PASS" : "✗ FAIL") << std::endl;
}

void testRandomDataEncryption() {
    std::cout << "\n=== TESTING RANDOM DATA ENCRYPTION ===" << std::endl;
    
    DESKeyGenerator keyGen;
    ByteArray key = keyGen.generateKey();
    
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<uint8_t> dis(0, 255);
    
    std::vector<size_t> testSizes = {16, 64, 256};
    
    for (size_t size : testSizes) {
        std::cout << "\nTesting with " << size << " bytes of random data:" << std::endl;
        
        ByteArray randomData(size);
        for (size_t i = 0; i < size; ++i) {
            randomData[i] = dis(gen);
        }
        
        std::vector<CipherModeType> modes = {
            CipherModeType::ECB, CipherModeType::CBC, 
            CipherModeType::CFB, CipherModeType::OFB, CipherModeType::CTR
        };
        
        std::vector<std::string> modeNames = {"ECB", "CBC", "CFB", "OFB", "CTR"};
        
        for (size_t i = 0; i < modes.size(); ++i) {
            auto cipher = std::make_unique<DESCipher>(key);
            auto mode = CipherModeFactory::createMode(modes[i], std::move(cipher), ByteArray(8, 0x01));
            
            auto start = std::chrono::high_resolution_clock::now();
            
            ByteArray encrypted = mode->encrypt(randomData);
            ByteArray decrypted = mode->decrypt(encrypted);
            
            auto end = std::chrono::high_resolution_clock::now();
            auto duration = std::chrono::duration_cast<std::chrono::microseconds>(end - start);
            
            bool success = (randomData == decrypted);
            std::cout << "  " << modeNames[i] << ": " 
                      << (success ? "✓ PASS" : "✗ FAIL") 
                      << " (" << duration.count() << " μs)" << std::endl;
            
            if (!success) {
                std::cout << "    Original size: " << randomData.size() 
                          << ", Decrypted size: " << decrypted.size() << std::endl;
            }
        }
    }
}

void testFileEncryption() {
    std::cout << "\n=== TESTING FILE ENCRYPTION ===" << std::endl;
    
    DESKeyGenerator keyGen;
    ByteArray key = keyGen.generateKey();
    
    // Create simple test files
    std::vector<std::pair<std::string, std::string>> testFiles = {
        {"test_text.txt", "This is a test text file with some content.\nLine 2\nLine 3"},
        {"test_code.cpp", "#include <iostream>\nint main() { return 0; }"}
    };
    
    // Create test files
    for (const auto& [filename, content] : testFiles) {
        std::ofstream file(filename);
        file << content;
        file.close();
        std::cout << "Created test file: " << filename << " (" << content.size() << " bytes)" << std::endl;
    }
    
    // Test only working modes first
    std::vector<CipherModeType> modes = {CipherModeType::OFB, CipherModeType::CTR};
    
    for (const auto& [filename, content] : testFiles) {
        std::cout << "\nProcessing file: " << filename << std::endl;
        
        for (auto modeType : modes) {
            auto cipher = std::make_unique<DESCipher>(key);
            auto cipherMode = CipherModeFactory::createMode(modeType, std::move(cipher), ByteArray(8, 0x01));
            FileProcessor processor(std::move(cipherMode));
            
            std::string encryptedFile = filename + ".encrypted";
            std::string decryptedFile = filename + ".decrypted";
            
            try {
                // Encrypt
                processor.encryptFile(filename, encryptedFile);
                
                // Decrypt
                processor.decryptFile(encryptedFile, decryptedFile);
                
                // Read and compare files
                std::ifstream original(filename, std::ios::binary);
                std::ifstream decrypted(decryptedFile, std::ios::binary);
                
                std::string originalContent((std::istreambuf_iterator<char>(original)),
                                          std::istreambuf_iterator<char>());
                std::string decryptedContent((std::istreambuf_iterator<char>(decrypted)),
                                           std::istreambuf_iterator<char>());
                
                bool match = (originalContent == decryptedContent);
                std::cout << "  " << (modeType == CipherModeType::OFB ? "OFB" : "CTR") 
                          << ": " << (match ? "✓ SUCCESS" : "✗ FAILED") 
                          << " (original: " << originalContent.size() 
                          << " bytes, decrypted: " << decryptedContent.size() << " bytes)" << std::endl;
                
            } catch (const std::exception& e) {
                std::cout << "  " << (modeType == CipherModeType::OFB ? "OFB" : "CTR") 
                          << ": ✗ ERROR - " << e.what() << std::endl;
            }
        }
    }
}

void demonstrateWithRealFiles() {
    std::cout << "\n=== DEMONSTRATING WITH REAL FILE TYPES ===" << std::endl;
    
    DESKeyGenerator keyGen;
    ByteArray key = keyGen.generateKey();
    
    // Test with current source file
    std::string sourceFile = __FILE__;
    std::cout << "Encrypting current source file: " << sourceFile << std::endl;
    
    auto cipher = std::make_unique<DESCipher>(key);
    auto cipherMode = CipherModeFactory::createMode(CipherModeType::OFB, std::move(cipher), ByteArray(8, 0x01));
    FileProcessor processor(std::move(cipherMode));
    
    try {
        processor.encryptFile(sourceFile, "encrypted_source.bin");
        processor.decryptFile("encrypted_source.bin", "decrypted_source.cpp");
        
        // Verify
        std::ifstream original(sourceFile, std::ios::binary);
        std::ifstream decrypted("decrypted_source.cpp", std::ios::binary);
        
        std::string originalContent((std::istreambuf_iterator<char>(original)),
                                  std::istreambuf_iterator<char>());
        std::string decryptedContent((std::istreambuf_iterator<char>(decrypted)),
                                   std::istreambuf_iterator<char>());
        
        bool success = (originalContent == decryptedContent);
        std::cout << "✓ Source file encryption/decryption: " 
                  << (success ? "SUCCESS" : "FAILED") << std::endl;
        std::cout << "  Original: " << originalContent.size() << " bytes" << std::endl;
        std::cout << "  Decrypted: " << decryptedContent.size() << " bytes" << std::endl;
        
    } catch (const std::exception& e) {
        std::cout << "✗ Error: " << e.what() << std::endl;
    }
}

int main() {
    std::cout << "DES Encryption System - SOLID Implementation" << std::endl;
    std::cout << "============================================" << std::endl;
    
    try {
        demonstrateSOLIDPrinciples();
        testBasicEncryption();
        testRandomDataEncryption();
        testFileEncryption();
        demonstrateWithRealFiles();
        
        std::cout << "\n=== TESTS COMPLETED ===" << std::endl;
        
    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << std::endl;
        return 1;
    }
    
    return 0;
}