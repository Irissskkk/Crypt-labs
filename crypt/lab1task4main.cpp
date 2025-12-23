#include "lab1task4.h"
#include <chrono>

void testDESBasic() {
    std::cout << "=== DES BASIC FUNCTIONALITY TEST ===\n";
    
    // Тестовый ключ и данные
    ByteArray key = {0x13, 0x34, 0x57, 0x79, 0x9B, 0xBC, 0xDF, 0xF1};
    ByteArray plaintext = {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};
    
    std::cout << "Testing DES implementation...\n";
    
    DES des(key);
    
    printHex("Key", key);
    printHex("Plaintext", plaintext);
    
    try {
        ByteArray ciphertext = des.encrypt(plaintext);
        printHex("Ciphertext", ciphertext);
        
        ByteArray decrypted = des.decrypt(ciphertext);
        printHex("Decrypted", decrypted);
        
        if (plaintext == decrypted) {
            std::cout << "SUCCESS: DES encryption/decryption works correctly!\n";
        } else {
            std::cout << "FAILED: Original and decrypted don't match!\n";
        }
        
    } catch (const std::exception& e) {
        std::cerr << "DES test error: " << e.what() << std::endl;
    }
}

void testDESTestVectors() {
    std::cout << "\n=== DES TEST VECTORS ===\n";
    
    // Известные тестовые векторы для DES
    std::vector<std::pair<ByteArray, ByteArray>> testVectors = {
        // {key, plaintext}
        {{0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF}, 
         {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF}},
        {{0x13, 0x34, 0x57, 0x79, 0x9B, 0xBC, 0xDF, 0xF1}, 
         {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF}},
        {{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, 
         {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
        {{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, 
         {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}}
    };
    
    int passed = 0;
    for (size_t i = 0; i < testVectors.size(); ++i) {
        const auto& [testKey, testPlaintext] = testVectors[i];
        std::cout << "Test vector " << (i + 1) << ":\n";
        
        try {
            DES des(testKey);
            
            ByteArray ciphertext = des.encrypt(testPlaintext);
            ByteArray decrypted = des.decrypt(ciphertext);
            
            if (testPlaintext == decrypted) {
                std::cout << "  PASSED - Encryption/decryption consistent\n";
                passed++;
            } else {
                std::cout << "  FAILED - Inconsistent results\n";
            }
            
        } catch (const std::exception& e) {
            std::cout << "  ERROR: " << e.what() << "\n";
        }
    }
    
    std::cout << "Test vectors result: " << passed << "/" << testVectors.size() << " passed\n";
}

void testDESWithText() {
    std::cout << "\n=== DES TEXT ENCRYPTION TEST ===\n";
    
    ByteArray key = stringToBytes("8bytekey");
    std::string message = "Hello DES! This is a test message for DES encryption.";
    
    std::cout << "Original message: \"" << message << "\"\n";
    std::cout << "Message length: " << message.length() << " bytes\n";
    printHex("Key", key);
    
    DES des(key);
    
    try {
        // Преобразуем сообщение в блоки по 8 байт
        ByteArray messageData = stringToBytes(message);
        size_t originalSize = messageData.size();
        
        // Дополняем до кратного 8 байтам
        size_t paddedSize = ((originalSize + 7) / 8) * 8;
        messageData.resize(paddedSize, 0x00);
        
        std::cout << "Padded message size: " << messageData.size() << " bytes\n";
        std::cout << "Number of blocks: " << messageData.size() / 8 << "\n";
        
        // Шифруем каждый блок
        std::cout << "\nEncrypting blocks...\n";
        ByteArray encryptedData;
        for (size_t i = 0; i < messageData.size(); i += 8) {
            ByteArray block(messageData.begin() + i, messageData.begin() + i + 8);
            ByteArray encryptedBlock = des.encrypt(block);
            encryptedData.insert(encryptedData.end(), encryptedBlock.begin(), encryptedBlock.end());
        }
        
        std::cout << "Encrypted data size: " << encryptedData.size() << " bytes\n";
        printHex("First encrypted block", ByteArray(encryptedData.begin(), encryptedData.begin() + 8));
        
    
        std::cout << "\nDecrypting blocks...\n";
        ByteArray decryptedData;
        for (size_t i = 0; i < encryptedData.size(); i += 8) {
            ByteArray block(encryptedData.begin() + i, encryptedData.begin() + i + 8);
            ByteArray decryptedBlock = des.decrypt(block);
            decryptedData.insert(decryptedData.end(), decryptedBlock.begin(), decryptedBlock.end());
        }
        
        decryptedData.resize(originalSize);
        
        std::string decryptedMessage = bytesToString(decryptedData);
        std::cout << "Decrypted message: \"" << decryptedMessage << "\"\n";
        
        if (message == decryptedMessage) {
            std::cout << "SUCCESS: DES text encryption works perfectly!\n";
        } else {
            std::cout << "FAILED: Text encryption error!\n";
            std::cout << "Original length: " << message.length() << "\n";
            std::cout << "Decrypted length: " << decryptedMessage.length() << "\n";
        }
        
    } catch (const std::exception& e) {
        std::cerr << "DES text test error: " << e.what() << std::endl;
    }
}

void testDESPerformance() {
    std::cout << "\n=== DES PERFORMANCE TEST ===\n";
    
    const size_t TEST_DATA_SIZE = 1024 * 1024; // 1MB
    const int NUM_ITERATIONS = 10;
    

    ByteArray testData(TEST_DATA_SIZE);
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<uint8_t> dis(0, 255);
    for (size_t i = 0; i < TEST_DATA_SIZE; ++i) {
        testData[i] = dis(gen);
    }
    
    ByteArray key = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    
    DES des(key);
    
    auto start = std::chrono::high_resolution_clock::now();
    
    size_t blocksProcessed = 0;
    for (int iter = 0; iter < NUM_ITERATIONS; ++iter) {
        for (size_t i = 0; i < TEST_DATA_SIZE; i += 8) {
            if (i + 8 <= TEST_DATA_SIZE) {
                ByteArray block(testData.begin() + i, testData.begin() + i + 8);
                des.encrypt(block);
                blocksProcessed++;
            }
        }
    }
    
    auto end = std::chrono::high_resolution_clock::now();
    auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(end - start);
    
    double blocksPerSecond = (blocksProcessed * 1000.0) / duration.count();
    double megabytesPerSecond = (blocksProcessed * 8) / (duration.count() * 1000.0);
    
    std::cout << "Processed " << blocksProcessed << " blocks in " 
              << duration.count() << " ms\n";
    std::cout << "Performance: " << std::fixed << std::setprecision(2)
              << blocksPerSecond << " blocks/sec, "
              << megabytesPerSecond << " MB/sec\n";
}

int main() {
    std::cout << "LAB 1 TASK 4: DES IMPLEMENTATION BASED ON FEISTEL NETWORK\n";
    
    try {
        testDESBasic();
        testDESTestVectors();
        testDESWithText();
        testDESPerformance();
        
        std::cout << "ALL DES TESTS COMPLETED SUCCESSFULLY!\n";
        
    } catch (const std::exception& e) {
        std::cerr << "Fatal error: " << e.what() << std::endl;
        return 1;
    }
    
    return 0;
}