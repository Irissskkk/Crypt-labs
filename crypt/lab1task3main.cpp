#include "lab1task3.h"
#include <chrono>

void testBasicFeistel() {
    std::cout << "BASIC FEISTEL NETWORK TEST\n";
    
    // Создаем простую сеть Фейстеля
    auto feistelFunction = std::make_unique<SimpleFeistelFunction>();
    auto keySchedule = std::make_unique<SimpleFeistelKeySchedule>();
    
    FeistelNetwork feistel(
        std::move(feistelFunction),
        std::move(keySchedule),
        8,  
        8  
    );
    
    // Тестовые данные
    ByteArray testBlock = {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};
    ByteArray mainKey = {0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0};
    
    std::cout << "Network Parameters:\n";
    std::cout << "  Rounds: 8\n";
    std::cout << "  Block size: 8 bytes (64 bits)\n";
    std::cout << "  Half-block size: 4 bytes (32 bits)\n\n";
    
    printHex("Test block", testBlock);
    printHex("Main key", mainKey);
    
    std::cout << "\nEncryption Process\n";
    ByteArray encrypted;
    try {
        encrypted = feistel.encrypt(testBlock, mainKey);
        printHex("Encrypted block", encrypted);
    } catch (const std::exception& e) {
        std::cerr << "Encryption error: " << e.what() << std::endl;
        return;
    }
    
    std::cout << "\nDecryption Process\n";
    ByteArray decrypted;
    try {
        decrypted = feistel.decrypt(encrypted, mainKey);
        printHex("Decrypted block", decrypted);
    } catch (const std::exception& e) {
        std::cerr << "Decryption error: " << e.what() << std::endl;
        return;
    }
    
    // Проверяем корректность
    std::cout << "\nVerification\n";
    if (testBlock == decrypted) {
        std::cout << "SUCCESS: Feistel network works correctly!\n";
        std::cout << "Original and decrypted blocks match perfectly.\n";
    } else {
        std::cout << "FAILED: Original and decrypted blocks don't match!\n";
        std::cout << "This indicates an error in the Feistel implementation.\n";
    }
}

void testAdvancedFeistel() {
    std::cout << "ADVANCED FEISTEL NETWORK TEST\n";
    
    // Создаем улучшенную сеть Фейстеля
    auto feistelFunction = std::make_unique<AdvancedFeistelFunction>();
    auto keySchedule = std::make_unique<AdvancedFeistelKeySchedule>();
    
    FeistelNetwork advancedFeistel(
        std::move(feistelFunction),
        std::move(keySchedule),
        16,  // 16 раундов
        16   // 16-байтовые блоки
    );
    
    // Тестовые данные
    ByteArray testBlock(16);
    for (size_t i = 0; i < testBlock.size(); ++i) {
        testBlock[i] = static_cast<uint8_t>(i * 17 + 42);
    }
    
    ByteArray mainKey = {0x0F, 0x1E, 0x2D, 0x3C, 0x4B, 0x5A, 0x69, 0x78};
    
    std::cout << "Advanced Network Parameters:\n";
    std::cout << "  Rounds: 16\n";
    std::cout << "  Block size: 16 bytes (128 bits)\n";
    std::cout << "  Features: S-box, complex key schedule\n\n";
    
    printHex("Test block", testBlock);
    printHex("Main key", mainKey);
    
    // Тестируем полный цикл
    try {
        ByteArray encrypted = advancedFeistel.encrypt(testBlock, mainKey);
        ByteArray decrypted = advancedFeistel.decrypt(encrypted, mainKey);
        
        printHex("Encrypted", encrypted);
        printHex("Decrypted", decrypted);
        
        if (testBlock == decrypted) {
            std::cout << "SUCCESS: Advanced Feistel network works correctly!\n";
        } else {
            std::cout << "FAILED: Advanced Feistel network error!\n";
        }
    } catch (const std::exception& e) {
        std::cerr << "Advanced test error: " << e.what() << std::endl;
    }
}

void testDifferentBlockSizes() {
    std::cout << "DIFFERENT BLOCK SIZES TEST\n";
    
    std::vector<size_t> blockSizes = {4, 8, 16, 32, 64};
    ByteArray mainKey = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    
    for (size_t blockSize : blockSizes) {
        std::cout << "\nTesting " << blockSize << "-byte blocks ---\n";
        
        try {
            auto feistelFunction = std::make_unique<SimpleFeistelFunction>();
            auto keySchedule = std::make_unique<SimpleFeistelKeySchedule>();
            
            FeistelNetwork feistel(
                std::move(feistelFunction),
                std::move(keySchedule),
                8,
                blockSize
            );
            
            // Создаем тестовый блок
            ByteArray testBlock(blockSize);
            for (size_t i = 0; i < blockSize; ++i) {
                testBlock[i] = static_cast<uint8_t>((i * 13 + 7) % 256);
            }
            
            // Тестируем шифрование/дешифрование
            ByteArray encrypted = feistel.encrypt(testBlock, mainKey);
            ByteArray decrypted = feistel.decrypt(encrypted, mainKey);
            
            if (testBlock == decrypted) {
                std::cout << blockSize * 8 << "-bit blocks: WORKING\n";
            } else {
                std::cout << blockSize * 8 << "-bit blocks: FAILED\n";
            }
            
        } catch (const std::exception& e) {
            std::cout << blockSize * 8 << "-bit blocks: ERROR - " << e.what() << "\n";
        }
    }
}

void testFeistelWithText() {
    std::cout << "FEISTEL NETWORK WITH TEXT DATA\n";
    
    // Создаем сеть Фейстеля для работы с текстом
    auto feistelFunction = std::make_unique<AdvancedFeistelFunction>();
    auto keySchedule = std::make_unique<AdvancedFeistelKeySchedule>();
    
    FeistelNetwork textFeistel(
        std::move(feistelFunction),
        std::move(keySchedule),
        12,  // 12 раундов
        16   // 16-байтовые блоки
    );
    
    std::string Message = "Message";
    ByteArray mainKey = stringToBytes("MySecretKey123");
    
    std::cout << "Original message: \"" << Message << "\"\n";
    std::cout << "Message length: " << Message.length() << " bytes\n";
    printHex("Main key", mainKey);
    
    try {
        // Преобразуем сообщение в байты
        ByteArray messageData = stringToBytes(Message);
        
        // Дополняем до размера блока
        size_t blockSize = textFeistel.blockSize();
        size_t paddedSize = ((messageData.size() + blockSize - 1) / blockSize) * blockSize;
        messageData.resize(paddedSize, 0x00);
        
        std::cout << "\nPadded message size: " << messageData.size() << " bytes\n";
        std::cout << "Number of blocks: " << messageData.size() / blockSize << "\n";
        
        // Шифруем каждый блок
        std::cout << "\nEncrypting Blocks\n";
        ByteArray encryptedData;
        for (size_t i = 0; i < messageData.size(); i += blockSize) {
            ByteArray block(messageData.begin() + i, messageData.begin() + i + blockSize);
            ByteArray encryptedBlock = textFeistel.encrypt(block, mainKey);
            encryptedData.insert(encryptedData.end(), encryptedBlock.begin(), encryptedBlock.end());
        }
        
        std::cout << "Encrypted data size: " << encryptedData.size() << " bytes\n";
        printHex("First encrypted block", ByteArray(encryptedData.begin(), encryptedData.begin() + 16));
        
        // Дешифруем каждый блок
        std::cout << "\nDecrypting Blocks\n";
        ByteArray decryptedData;
        for (size_t i = 0; i < encryptedData.size(); i += blockSize) {
            ByteArray block(encryptedData.begin() + i, encryptedData.begin() + i + blockSize);
            ByteArray decryptedBlock = textFeistel.decrypt(block, mainKey);
            decryptedData.insert(decryptedData.end(), decryptedBlock.begin(), decryptedBlock.end());
        }
        
        decryptedData.resize(Message.length());
        
        std::string decryptedMessage = bytesToString(decryptedData);
        
        std::cout << "Decrypted message: \"" << decryptedMessage << "\"\n\n";
        
        if (Message == decryptedMessage) {
            std::cout << "SUCCESS: Text encryption/decryption works perfectly!\n";
        } else {
            std::cout << "FAILED: Text encryption/decryption error!\n";
            std::cout << "Original length: " << Message.length() << "\n";
            std::cout << "Decrypted length: " << decryptedMessage.length() << "\n";
        }
        
    } catch (const std::exception& e) {
        std::cerr << "Text encryption error: " << e.what() << std::endl;
    }
}

void benchmarkFeistel() {
    std::cout << "FEISTEL NETWORK BENCHMARK\n";
    
    const size_t TEST_DATA_SIZE = 1024 * 1024; // 1MB
    const int NUM_ITERATIONS = 1000;
    
    // Создаем тестовые данные
    ByteArray testData(TEST_DATA_SIZE);
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<uint8_t> dis(0, 255);
    for (size_t i = 0; i < TEST_DATA_SIZE; ++i) {
        testData[i] = dis(gen);
    }
    
    ByteArray mainKey = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    
    // Тестируем разные конфигурации
    std::vector<std::pair<size_t, size_t>> configurations = {
        {8, 8},   // 8 раундов, 8-байтовые блоки
        {16, 8},  // 16 раундов, 8-байтовые блоки  
        {8, 16},  // 8 раундов, 16-байтовые блоки
        {16, 16}  // 16 раундов, 16-байтовые блоки
    };
    
    for (const auto& config : configurations) {
        size_t rounds = config.first;
        size_t blockSize = config.second;
        
        std::cout << "\nConfiguration: " << rounds << " rounds, " 
                  << blockSize * 8 << "-bit blocks ---\n";
        
        try {
            auto feistelFunction = std::make_unique<SimpleFeistelFunction>();
            auto keySchedule = std::make_unique<SimpleFeistelKeySchedule>();
            
            FeistelNetwork feistel(
                std::move(feistelFunction),
                std::move(keySchedule),
                rounds,
                blockSize
            );
            
            auto start = std::chrono::high_resolution_clock::now();
            
            size_t blocksProcessed = 0;
            for (int iter = 0; iter < NUM_ITERATIONS; ++iter) {
                for (size_t i = 0; i < TEST_DATA_SIZE; i += blockSize) {
                    if (i + blockSize <= TEST_DATA_SIZE) {
                        ByteArray block(testData.begin() + i, testData.begin() + i + blockSize);
                        feistel.encrypt(block, mainKey);
                        blocksProcessed++;
                    }
                }
            }
            
            auto end = std::chrono::high_resolution_clock::now();
            auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(end - start);
            
            double blocksPerSecond = (blocksProcessed * 1000.0) / duration.count();
            double megabytesPerSecond = (blocksProcessed * blockSize) / (duration.count() * 1000.0);
            
            std::cout << "Processed " << blocksProcessed << " blocks in " 
                      << duration.count() << " ms\n";
            std::cout << "Performance: " << std::fixed << std::setprecision(2)
                      << blocksPerSecond << " blocks/sec, "
                      << megabytesPerSecond << " MB/sec\n";
                      
        } catch (const std::exception& e) {
            std::cout << "Benchmark error: " << e.what() << "\n";
        }
    }
}

int main() {
    std::cout << "LAB 1 TASK 3: FEISTEL NETWORK IMPLEMENTATION\n";
    
    try {
        testBasicFeistel();
        testAdvancedFeistel();
        testDifferentBlockSizes();
        testFeistelWithText();
        benchmarkFeistel();
        
        std::cout << "ALL TESTS COMPLETED SUCCESSFULLY!\n";
        
    } catch (const std::exception& e) {
        std::cerr << "Fatal error: " << e.what() << std::endl;
        return 1;
    }
    
    return 0;
}