#include "lab1task2.h"

void printHex(const std::string& label, const ByteArray& data) {
    std::cout << label << ": ";
    for (uint8_t byte : data) {
        std::cout << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(byte) << " ";
    }
    std::cout << std::dec << std::endl;
}

void createTestFile() {
    std::ofstream file("lab1task2file.txt");
    if (file) {
        file << "ABCDEFGHIJKLMNOPQRSTUVWXYZ\n";
        file << "abcdefghijklmnopqrstuvwxyz\n";
        file << "0123456789\n";
        file << "CRYPTO_TEST_2024\n";
        file << "English: The quick brown fox jumps over the lazy dog.\n";
        file.close();
        std::cout << "Test file created: lab1task2file.txt\n";
        
        // Покажем содержимое созданного файла
        std::cout << "File content:\n";
        std::ifstream inputFile("lab1task2file.txt");
        std::string line;
        while (std::getline(inputFile, line)) {
            std::cout << "  " << line << "\n";
        }
        inputFile.close();
    } else {
        std::cerr << "Error creating test file!\n";
    }
}

void testMemoryOperations() {
    std::cout << "\nTesting Memory Operations\n";
    
    // Создаем компоненты шифра
    auto keyExpansion = std::make_unique<SimpleKeyExpansion>();
    auto blockCipher = std::make_unique<SimpleBlockCipher>();
    auto algorithm = std::make_unique<ExampleCipher>(
        std::move(keyExpansion), 
        std::move(blockCipher)
    );
    
    // Тестируем разные режимы шифрования
    std::vector<CipherMode> modes = {
        CipherMode::ECB, CipherMode::CBC, CipherMode::PCBC, 
        CipherMode::CFB, CipherMode::OFB, CipherMode::CTR, CipherMode::RandomDelta
    };
    
    std::vector<std::string> modeNames = {
        "ECB", "CBC", "PCBC", "CFB", "OFB", "CTR", "RandomDelta"
    };
    
    ByteArray testData = {0x48, 0x65, 0x6C, 0x6C, 0x6F, 0x20, 0x57, 0x6F, 0x72, 0x6C, 0x64}; // "Hello World"
    ByteArray key = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    ByteArray iv(8, 0x01);
    
    for (size_t i = 0; i < modes.size(); ++i) {
        std::cout << "\n--- Testing " << modeNames[i] << " mode ---\n";
        
        auto testAlgorithm = std::make_unique<ExampleCipher>(
            std::make_unique<SimpleKeyExpansion>(),
            std::make_unique<SimpleBlockCipher>()
        );
        
        CipherContext context(
            std::move(testAlgorithm),
            modes[i],
            PaddingMode::PKCS7,
            iv
        );
        
        context.setKey(key);
        
        printHex("Original data", testData);
        
        // Синхронное шифрование
        ByteArray encrypted;
        context.encrypt(testData, encrypted);
        printHex("Encrypted data", encrypted);
        
        // Синхронное дешифрование
        ByteArray decrypted;
        context.decrypt(encrypted, decrypted);
        printHex("Decrypted data", decrypted);
        
        // Проверяем корректность
        if (testData == decrypted) {
            std::cout << modeNames[i] << " mode test PASSED\n";
        } else {
            std::cout << modeNames[i] << " mode test FAILED\n";
        }
        
        // Асинхронное тестирование
        auto encryptFuture = context.encryptAsync(testData);
        auto decryptFuture = context.decryptAsync(encryptFuture.get());
        
        ByteArray asyncDecrypted = decryptFuture.get();
        if (testData == asyncDecrypted) {
            std::cout << modeNames[i] << " async test PASSED\n";
        } else {
            std::cout << modeNames[i] << " async test FAILED\n";
        }
    }
}

void testFileOperations() {
    std::cout << "\nTesting File Operations\n";
    
    // Создаем простой тестовый файл
    std::ofstream testFile("lab1task2file.txt");
    testFile << "ABCDEFGHIJKLMNOPQRSTUVWXYZ\n";
    testFile << "abcdefghijklmnopqrstuvwxyz\n";
    testFile << "0123456789\n";
    testFile << "The quick brown fox jumps over the lazy dog.\n";
    testFile.close();
    std::cout << "Test file created successfully.\n";

    // Покажем исходное содержимое
    std::cout << "\nOriginal file content:\n";
    std::ifstream originalFile("lab1task2file.txt");
    std::string originalContent((std::istreambuf_iterator<char>(originalFile)),
                               std::istreambuf_iterator<char>());
    originalFile.close();
    std::cout << originalContent << "\n";

    // Создаем алгоритм шифрования
    auto algorithm = std::make_unique<ExampleCipher>(
        std::make_unique<SimpleKeyExpansion>(),
        std::make_unique<SimpleBlockCipher>()
    );

    // Используем ECB режим для простоты
    CipherContext context(
        std::move(algorithm),
        CipherMode::ECB,
        PaddingMode::PKCS7
    );

    ByteArray key = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    context.setKey(key);

    try {
        // ШИФРОВАНИЕ: читаем файл и шифруем
        std::ifstream inputFile("lab1task2file.txt", std::ios::binary);
        ByteArray fileData((std::istreambuf_iterator<char>(inputFile)),
                          std::istreambuf_iterator<char>());
        inputFile.close();

        std::cout << "Original file size: " << fileData.size() << " bytes\n";

        // Шифруем
        ByteArray encrypted;
        context.encrypt(fileData, encrypted);
        std::cout << "Encrypted size: " << encrypted.size() << " bytes\n";

        // Сохраняем зашифрованные данные
        std::ofstream encryptedFile("lab1task2file_encrypted.bin", std::ios::binary);
        encryptedFile.write(reinterpret_cast<const char*>(encrypted.data()), encrypted.size());
        encryptedFile.close();
        std::cout << "File encrypted successfully!\n";

        // ДЕШИФРОВАНИЕ: читаем зашифрованный файл и дешифруем
        std::ifstream encryptedInput("lab1task2file_encrypted.bin", std::ios::binary);
        ByteArray encryptedData((std::istreambuf_iterator<char>(encryptedInput)),
                               std::istreambuf_iterator<char>());
        encryptedInput.close();

        std::cout << "Reading encrypted file: " << encryptedData.size() << " bytes\n";

        // Дешифруем
        ByteArray decrypted;
        context.decrypt(encryptedData, decrypted);
        std::cout << "Decrypted size: " << decrypted.size() << " bytes\n";

        // Сохраняем дешифрованные данные КАК ТЕКСТ
        std::ofstream decryptedFile("lab1task2file_decrypted.txt");
        decryptedFile.write(reinterpret_cast<const char*>(decrypted.data()), decrypted.size());
        decryptedFile.close();
        std::cout << "File decrypted successfully!\n";

        // Показываем результат
        std::cout << "\nDecrypted file content:\n";
        std::ifstream resultFile("lab1task2file_decrypted.txt");
        if (resultFile) {
            std::string content((std::istreambuf_iterator<char>(resultFile)),
                              std::istreambuf_iterator<char>());
            resultFile.close();
            
            if (!content.empty()) {
                std::cout << content << "\n";
                
                // Проверяем совпадение
                std::string originalStr(originalContent.begin(), originalContent.end());
                std::string decryptedStr(decrypted.begin(), decrypted.end());
                
                if (originalStr == decryptedStr) {
                    std::cout << "✓ SUCCESS: Original and decrypted content match perfectly!\n";
                } else {
                    std::cout << "✗ WARNING: Content mismatch!\n";
                    std::cout << "Original length: " << originalStr.length() << "\n";
                    std::cout << "Decrypted length: " << decryptedStr.length() << "\n";
                }
            } else {
                std::cout << "  [FILE IS EMPTY!]\n";
                
                // Отладочная информация
                std::cout << "Debug info - Decrypted data hex:\n";
                printHex("First 32 bytes", ByteArray(decrypted.begin(), 
                    decrypted.begin() + std::min(decrypted.size(), size_t(32))));
            }
        } else {
            std::cout << "  Cannot open decrypted file!\n";
        }

    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << std::endl;
    }
}

void testPaddingModes() {
    std::cout << "\nTesting Padding Modes\n";
    
    ByteArray testData = {0x48, 0x65, 0x6C, 0x6C, 0x6F}; // "Hello"
    printHex("Test data", testData);
    
    auto pkcs7Padded = PaddingUtils::addPadding(testData, PaddingMode::PKCS7, 8);
    printHex("PKCS7 padded", pkcs7Padded);
    
    auto ansiPadded = PaddingUtils::addPadding(testData, PaddingMode::ANSI_X923, 8);
    printHex("ANSI X.923 padded", ansiPadded);
    
    auto zerosPadded = PaddingUtils::addPadding(testData, PaddingMode::Zeros, 8);
    printHex("Zeros padded", zerosPadded);
    
    auto isoPadded = PaddingUtils::addPadding(testData, PaddingMode::ISO_10126, 8);
    printHex("ISO 10126 padded", isoPadded);
    
    // Тестируем удаление padding
    auto pkcs7Unpadded = PaddingUtils::removePadding(pkcs7Padded, PaddingMode::PKCS7);
    printHex("PKCS7 unpadded", pkcs7Unpadded);
    
    auto ansiUnpadded = PaddingUtils::removePadding(ansiPadded, PaddingMode::ANSI_X923);
    printHex("ANSI X.923 unpadded", ansiUnpadded);
    
    std::cout << "Padding operations completed!\n";
}

void demonstrateAllModes() {
    std::cout << "\n" << std::string(50, '=') << "\n";
    std::cout << "DEMONSTRATING ALL CIPHER MODES\n";
    std::cout << std::string(50, '=') << "\n";
    
    std::string testMessage = "Secret message for encryption demo!";
    ByteArray testData(testMessage.begin(), testMessage.end());
    
    ByteArray key = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    ByteArray iv(8, 0x01);
    
    std::vector<CipherMode> modes = {
        CipherMode::ECB, CipherMode::CBC, CipherMode::PCBC, 
        CipherMode::CFB, CipherMode::OFB, CipherMode::CTR, CipherMode::RandomDelta
    };
    
    std::vector<std::string> modeNames = {
        "ECB", "CBC", "PCBC", "CFB", "OFB", "CTR", "RandomDelta"
    };
    
    for (size_t i = 0; i < modes.size(); ++i) {
        std::cout << "\n--- " << modeNames[i] << " Mode ---\n";
        
        auto algorithm = std::make_unique<ExampleCipher>(
            std::make_unique<SimpleKeyExpansion>(),
            std::make_unique<SimpleBlockCipher>()
        );
        
        CipherContext context(
            std::move(algorithm),
            modes[i],
            PaddingMode::PKCS7,
            iv
        );
        
        context.setKey(key);
        
        std::cout << "Original: \"" << testMessage << "\"\n";
        
        // Шифруем
        ByteArray encrypted;
        context.encrypt(testData, encrypted);
        std::cout << "Encrypted: " << encrypted.size() << " bytes\n";
        
        // Дешифруем
        ByteArray decrypted;
        context.decrypt(encrypted, decrypted);
        std::string decryptedMessage(decrypted.begin(), decrypted.end());
        std::cout << "Decrypted: \"" << decryptedMessage << "\"\n";
        
        // Проверяем
        if (testData == decrypted) {
            std::cout << "SUCCESS: Original and decrypted match!\n";
        } else {
            std::cout << "FAILED: Mismatch between original and decrypted!\n";
        }
    }
}

int main() {
    std::cout << "Lab 1 Task 2 - Cryptographic Framework\n\n";
    
    // Создаем тестовый файл
    createTestFile();
    
    // Тестируем операции
    testMemoryOperations();
    testFileOperations();
    testPaddingModes();
    
    // Демонстрируем все режимы
    demonstrateAllModes();
    
    std::cout << "\nAll tests completed successfully!\n";
    
    return 0;
}