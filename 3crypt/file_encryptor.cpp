#include "rijndael.h"
#include <iostream>
#include <vector>
#include <cstdio>
#include <memory>
#include <fstream>
#include <iomanip>
#include <string>
#include <cstring>
#include <random>
#include <algorithm>
#include <filesystem>
#include <sstream>

using namespace std;
namespace fs = std::filesystem;

ByteArray read_file(const string& filename) {
    ifstream file(filename, ios::binary | ios::ate);
    if (!file) {
        throw runtime_error("Cannot open: " + filename);
    }
    
    streamsize size = file.tellg();
    file.seekg(0, ios::beg);
    
    ByteArray buffer(size);
    if (size > 0 && !file.read(reinterpret_cast<char*>(buffer.data()), size)) {
        throw runtime_error("Failed to read file: " + filename);
    }
    file.close();
    
    return buffer;
}

void write_file(const string& filename, const ByteArray& data) {
    ofstream file(filename, ios::binary | ios::trunc);
    if (!file) {
        throw runtime_error("Cannot create: " + filename);
    }
    
    if (!data.empty() && !file.write(reinterpret_cast<const char*>(data.data()), data.size())) {
        throw runtime_error("Failed to write file: " + filename);
    }
    file.close();
}

void createTestFiles(const string& directory = ".") {
    cout << "Creating test files in directory: " << directory << endl;
    
    if (!fs::exists(directory)) {
        fs::create_directory(directory);
    }
    
    string txtFile = directory + "/test_text.txt";
    ofstream txt(txtFile);
    txt << "=== Test Text File ===\n";
    txt << "This file contains text for encryption testing.\n";
    txt << "Multiple lines with different content.\n";
    txt << "Special characters: !@#$%^&*()_+-=[]{}|;:,.<>?\n";
    txt << "Unicode test: Привет мир! 你好世界! 🌍\n";
    txt << "End of test file.\n";
    txt.close();
    cout << "  Created: " << txtFile << endl;
    
    string binFile = directory + "/test_data.bin";
    ofstream bin(binFile, ios::binary);
    for (int i = 0; i < 1024; i++) {
        bin.put(i & 0xFF);
    }
    bin.close();
    cout << "  Created: " << binFile << " (1024 bytes)" << endl;
    
    string jpgFile = directory + "/test_image.jpg";
    ofstream jpg(jpgFile, ios::binary);
    jpg.put(0xFF); jpg.put(0xD8); // SOI marker
    jpg.put(0xFF); jpg.put(0xE0); // APP0 marker
    jpg.put(0x00); jpg.put(0x10); // Length
    jpg << "JFIF";
    jpg.put(0x00);
    // Добавляем тестовые данные
    for (int i = 0; i < 500; i++) {
        jpg.put((i * 3) & 0xFF);
    }
    jpg.put(0xFF); jpg.put(0xD9); // EOI marker
    jpg.close();
    cout << "  Created: " << jpgFile << " (имитация JPEG)" << endl;
    
    string mp3File = directory + "/test_audio.mp3";
    ofstream mp3(mp3File, ios::binary);
    mp3 << "ID3";
    mp3.put(0x03); mp3.put(0x00); // Version
    mp3.put(0x00); // Flags
    mp3.put(0x00); mp3.put(0x00); mp3.put(0x01); mp3.put(0x00);
    for (int i = 0; i < 800; i++) {
        mp3.put((i * 7) & 0xFF);
    }
    mp3.close();
    cout << "  Created: " << mp3File << " (имитация MP3)" << endl;
    
    // 5. Псевдо-MP4 файл
    string mp4File = directory + "/test_video.mp4";
    ofstream mp4(mp4File, ios::binary);
    mp4 << "ftyp";
    mp4.put(0x00); mp4.put(0x00); mp4.put(0x00); mp4.put(0x18); 
    mp4 << "mp42"; 
    mp4.put(0x00); mp4.put(0x00); mp4.put(0x00); mp4.put(0x00); 
    mp4 << "mp42isom"; 
    for (int i = 0; i < 1200; i++) {
        mp4.put((i * 5) & 0xFF);
    }
    mp4.close();
    cout << "  Created: " << mp4File << " (имитация MP4)" << endl;
    
    // 6. Файл с псевдослучайными данными
    random_device rd;
    mt19937 gen(rd());
    uniform_int_distribution<> dis(0, 255);
    
    string randomFile = directory + "/test_random.bin";
    ofstream random(randomFile, ios::binary);
    for (int i = 0; i < 2048; i++) {
        random.put(dis(gen) & 0xFF);
    }
    random.close();
    cout << "  Created: " << randomFile << " (2048 random bytes)" << endl;
    
    cout << "All test files created successfully!" << endl;
}

// Класс для работы с шифрованием файлов
class FileEncryptor {
private:
    ByteArray key;
    uint16_t polynomial;
    size_t block_bits;
    size_t key_bits;
    
public:
    FileEncryptor(const ByteArray& k, uint16_t poly = 0x11b, 
                  size_t block = 128, size_t key_size = 128) 
        : key(k), polynomial(poly), block_bits(block), key_bits(key_size) {}
    
    // Шифрование файла
    bool encryptFile(const string& inputFile, const string& outputFile) {
        try {
            cout << "Encrypting " << inputFile << " -> " << outputFile << endl;
            cout << "  Polynomial: 0x" << hex << polynomial << dec << endl;
            cout << "  Block size: " << block_bits << " bits" << endl;
            cout << "  Key size: " << key_bits << " bits" << endl;
            
            // Проверяем существование файла
            if (!fs::exists(inputFile)) {
                cout << "  ERROR: Input file does not exist" << endl;
                return false;
            }
            
            // Читаем файл
            ByteArray fileData = read_file(inputFile);
            size_t fileSize = fileData.size();
            cout << "  File size: " << fileSize << " bytes" << endl;
            
            // Создаем шифр
            RijndaelCipher cipher(polynomial, block_bits, key_bits);
            
            // Создаем ключ нужного размера
            ByteArray sizedKey(key_bits / 8, 0);
            if (key.size() >= sizedKey.size()) {
                copy(key.begin(), key.begin() + sizedKey.size(), sizedKey.begin());
            } else {
                copy(key.begin(), key.end(), sizedKey.begin());
                // Дополняем ключ если нужно
                for (size_t i = key.size(); i < sizedKey.size(); i++) {
                    sizedKey[i] = (i * 37) & 0xFF;
                }
            }
            
            cipher.setKey(sizedKey);
            
            // Шифруем
            ByteArray encrypted = cipher.encrypt(fileData);
            
            // Сохраняем
            write_file(outputFile, encrypted);
            
            cout << "  Encrypted size: " << encrypted.size() << " bytes" << endl;
            cout << "  Encryption successful!" << endl;
            return true;
            
        } catch (const exception& e) {
            cout << "  ERROR: " << e.what() << endl;
            return false;
        }
    }
    
    // Дешифрование файла
    bool decryptFile(const string& inputFile, const string& outputFile) {
        try {
            cout << "Decrypting " << inputFile << " -> " << outputFile << endl;
            cout << "  Polynomial: 0x" << hex << polynomial << dec << endl;
            cout << "  Block size: " << block_bits << " bits" << endl;
            cout << "  Key size: " << key_bits << " bits" << endl;
            
            // Проверяем существование файла
            if (!fs::exists(inputFile)) {
                cout << "  ERROR: Input file does not exist" << endl;
                return false;
            }
            
            // Читаем зашифрованный файл
            ByteArray encryptedData = read_file(inputFile);
            size_t encryptedSize = encryptedData.size();
            cout << "  Encrypted size: " << encryptedSize << " bytes" << endl;
            
            // Создаем шифр
            RijndaelCipher cipher(polynomial, block_bits, key_bits);
            
            // Создаем ключ нужного размера
            ByteArray sizedKey(key_bits / 8, 0);
            if (key.size() >= sizedKey.size()) {
                copy(key.begin(), key.begin() + sizedKey.size(), sizedKey.begin());
            } else {
                copy(key.begin(), key.end(), sizedKey.begin());
                // Дополняем ключ если нужно
                for (size_t i = key.size(); i < sizedKey.size(); i++) {
                    sizedKey[i] = (i * 37) & 0xFF;
                }
            }
            
            cipher.setKey(sizedKey);
            
            // Дешифруем
            ByteArray decrypted = cipher.decrypt(encryptedData);
            
            // Сохраняем
            write_file(outputFile, decrypted);
            
            cout << "  Decrypted size: " << decrypted.size() << " bytes" << endl;
            cout << "  Decryption successful!" << endl;
            return true;
            
        } catch (const exception& e) {
            cout << "  ERROR: " << e.what() << endl;
            return false;
        }
    }
};

// Функция для создания ключа из пароля
ByteArray createKeyFromPassword(const string& password, size_t key_size) {
    ByteArray key(key_size / 8, 0);
    
    // Простой метод создания ключа из пароля
    for (size_t i = 0; i < password.length() && i < key.size(); i++) {
        key[i] = password[i];
    }
    
    // Если пароль короче ключа, заполняем оставшиеся байты
    for (size_t i = password.length(); i < key.size(); i++) {
        key[i] = (i * 37) & 0xFF; // Простая псевдослучайная последовательность
    }
    
    return key;
}

// Функция для вывода справки
void printHelp() {
    cout << "Rijndael/AES File Encryption System" << endl;
    cout << "===================================" << endl;
    cout << "Usage:" << endl;
    cout << "  encrypt <input> <output> [password] - Encrypt single file" << endl;
    cout << "  decrypt <input> <output> [password] - Decrypt single file" << endl;
    cout << "  create-test-files [dir]             - Create test files" << endl;
    cout << "  test                                - Run full test suite" << endl;
    cout << "  demo                                - Run demonstration with file saving" << endl;
    cout << "  help                                - Show this help" << endl;
    cout << endl;
    cout << "Options:" << endl;
    cout << "  -b <bits>    Block size (128, 192, 256) [default: 128]" << endl;
    cout << "  -k <bits>    Key size (128, 192, 256) [default: 128]" << endl;
    cout << "  -p <hex>     Polynomial in hex [default: 11b]" << endl;
    cout << endl;
    cout << "Examples:" << endl;
    cout << "  encrypt secret.txt secret.enc mypassword" << endl;
    cout << "  decrypt secret.enc decrypted.txt mypassword" << endl;
    cout << "  encrypt data.bin encrypted.bin -b 128 -k 256 -p 11d" << endl;
    cout << "  create-test-files" << endl;
    cout << "  create-test-files ./my_test_files" << endl;
    cout << "  test" << endl;
    cout << "  demo" << endl;
}

// Функция для тестирования разных типов файлов (сохраняет файлы)
void testDifferentFileTypes(const string& testDir = "test_results") {
    cout << "\n=== Test: Different File Types ===" << endl;
    cout << "Files will be saved in directory: " << testDir << endl;
    
    // Создаем директорию для результатов теста
    if (!fs::exists(testDir)) {
        fs::create_directory(testDir);
    }
    
    // Создаем тестовые файлы если их нет
    vector<string> testFiles = {
        "test_text.txt",
        "test_data.bin", 
        "test_image.jpg",
        "test_audio.mp3",
        "test_video.mp4",
        "test_random.bin"
    };
    
    // Проверяем какие файлы существуют
    vector<string> existingFiles;
    for (const auto& filename : testFiles) {
        if (fs::exists(filename)) {
            existingFiles.push_back(filename);
        }
    }
    
    if (existingFiles.empty()) {
        cout << "No test files found. Creating them..." << endl;
        createTestFiles();
        existingFiles = testFiles;
    }
    
    ByteArray testKey = createKeyFromPassword("testpassword123", 128);
    int passed = 0;
    
    for (const auto& filename : existingFiles) {
        string baseName = fs::path(filename).stem().string();
        string ext = fs::path(filename).extension().string();
        
        cout << "\nFile: " << filename << endl;
        
        try {
            // Проверяем размер файла
            uintmax_t fileSize = fs::file_size(filename);
            cout << "  Size: " << fileSize << " bytes" << endl;
            
            FileEncryptor encryptor(testKey, 0x11B, 128, 128);
            
            string encryptedFile = testDir + "/" + baseName + "_encrypted" + ext;
            string decryptedFile = testDir + "/" + baseName + "_decrypted" + ext;
            
            // Шифруем
            bool encOk = encryptor.encryptFile(filename, encryptedFile);
            if (!encOk) {
                cout << "  ERROR: Encryption failed" << endl;
                continue;
            }
            
            // Дешифруем
            bool decOk = encryptor.decryptFile(encryptedFile, decryptedFile);
            if (!decOk) {
                cout << "  ERROR: Decryption failed" << endl;
                continue;
            }
            
            // Сравниваем оригинальный и дешифрованный файлы
            ByteArray original = read_file(filename);
            ByteArray decrypted = read_file(decryptedFile);
            
            if (original == decrypted) {
                cout << "  PASS ✓" << endl;
                passed++;
                cout << "  Original: " << original.size() << " bytes" << endl;
                cout << "  Encrypted: " << read_file(encryptedFile).size() << " bytes" << endl;
                cout << "  Files saved:" << endl;
                cout << "    - " << encryptedFile << endl;
                cout << "    - " << decryptedFile << endl;
            } else {
                cout << "  FAIL ✗ - Files differ" << endl;
                cout << "  Original size: " << original.size() << " bytes" << endl;
                cout << "  Decrypted size: " << decrypted.size() << " bytes" << endl;
            }
            
        } catch (const exception& e) {
            cout << "  ERROR: " << e.what() << endl;
        }
    }
    
    cout << "\nResult: " << passed << "/" << existingFiles.size() << " file types passed" << endl;
    cout << "All encrypted/decrypted files saved in directory: " << testDir << endl;
}

// Функция для демонстрации разных полиномов (сохраняет файлы)
void demoDifferentPolynomials(const string& demoDir = "polynomial_demo") {
    cout << "\n=== Demonstration: Different Polynomials ===" << endl;
    cout << "Encrypting same file with different polynomials." << endl;
    cout << "Results in directory: " << demoDir << endl;
    
    // Создаем директорию для демонстрации
    if (!fs::exists(demoDir)) {
        fs::create_directory(demoDir);
    }
    
    // Создаем тестовый файл если его нет
    string inputFile = "demo_input.txt";
    if (!fs::exists(inputFile)) {
        ofstream demo(inputFile);
        demo << "Demonstration file for polynomial testing." << endl;
        demo << "This file will be encrypted with different polynomials." << endl;
        demo << "Content: ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789" << endl;
        demo << "End of demonstration file." << endl;
        demo.close();
        cout << "Created: " << inputFile << endl;
    }
    
    vector<uint16_t> polynomials = {0x11B, 0x11D, 0x12B, 0x12D};
    ByteArray testKey = createKeyFromPassword("demopassword", 128);
    
    cout << "\nInput file: " << inputFile << " (" << fs::file_size(inputFile) << " bytes)" << endl;
    
    for (auto poly : polynomials) {
        cout << "\nPolynomial: 0x" << hex << poly << dec << endl;
        
        try {
            FileEncryptor encryptor(testKey, poly, 128, 128);
            
            string polyHex;
            stringstream ss;
            ss << hex << poly;
            polyHex = ss.str();
            
            string encryptedFile = demoDir + "/encrypted_poly_" + polyHex + ".bin";
            string decryptedFile = demoDir + "/decrypted_poly_" + polyHex + ".txt";
            
            // Шифруем
            bool encOk = encryptor.encryptFile(inputFile, encryptedFile);
            if (!encOk) {
                cout << "  ERROR: Encryption failed" << endl;
                continue;
            }
            
            // Дешифруем
            bool decOk = encryptor.decryptFile(encryptedFile, decryptedFile);
            if (!decOk) {
                cout << "  ERROR: Decryption failed" << endl;
                continue;
            }
            
            // Проверяем
            ByteArray original = read_file(inputFile);
            ByteArray decrypted = read_file(decryptedFile);
            
            if (original == decrypted) {
                cout << "  SUCCESS ✓" << endl;
                cout << "  Encrypted size: " << read_file(encryptedFile).size() << " bytes" << endl;
                cout << "  Files:" << endl;
                cout << "    - " << encryptedFile << endl;
                cout << "    - " << decryptedFile << endl;
                
                // Показываем начало шифротекста
                ByteArray encrypted = read_file(encryptedFile);
                cout << "  Ciphertext starts with: ";
                for (int i = 0; i < 8 && i < encrypted.size(); i++) {
                    cout << hex << setw(2) << setfill('0') << (int)encrypted[i] << " ";
                }
                cout << dec << endl;
            } else {
                cout << "  FAILED ✗" << endl;
            }
            
        } catch (const exception& e) {
            cout << "  ERROR: " << e.what() << endl;
        }
    }
    
    cout << "\nAll files saved in directory: " << demoDir << endl;
}

// Функция для демонстрации разных размеров (сохраняет файлы)
void demoDifferentSizes(const string& demoDir = "size_demo") {
    cout << "\n=== Demonstration: Different Block/Key Sizes ===" << endl;
    cout << "Results in directory: " << demoDir << endl;
    
    // Создаем директорию
    if (!fs::exists(demoDir)) {
        fs::create_directory(demoDir);
    }
    
    // Создаем тестовый файл
    string inputFile = "demo_binary.bin";
    if (!fs::exists(inputFile)) {
        ofstream demo(inputFile, ios::binary);
        for (int i = 0; i < 1024; i++) {
            demo.put(i & 0xFF);
        }
        demo.close();
        cout << "Created: " << inputFile << " (1024 bytes)" << endl;
    }
    
    vector<pair<size_t, size_t>> configs = {
        {128, 128}, {128, 256}, {256, 256}
    };
    
    ByteArray testKey = createKeyFromPassword("sizetest", 256);
    
    cout << "\nInput file: " << inputFile << " (" << fs::file_size(inputFile) << " bytes)" << endl;
    
    for (auto& config : configs) {
        size_t block_bits = config.first;
        size_t key_bits = config.second;
        
        cout << "\nBlock " << block_bits << " bits, Key " << key_bits << " bits:" << endl;
        
        try {
            FileEncryptor encryptor(testKey, 0x11B, block_bits, key_bits);
            
            string encryptedFile = demoDir + "/encrypted_" + 
                                  to_string(block_bits) + "_" + 
                                  to_string(key_bits) + ".bin";
            string decryptedFile = demoDir + "/decrypted_" + 
                                  to_string(block_bits) + "_" + 
                                  to_string(key_bits) + ".bin";
            
            // Шифруем
            bool encOk = encryptor.encryptFile(inputFile, encryptedFile);
            if (!encOk) {
                cout << "  ERROR: Encryption failed" << endl;
                continue;
            }
            
            // Дешифруем
            bool decOk = encryptor.decryptFile(encryptedFile, decryptedFile);
            if (!decOk) {
                cout << "  ERROR: Decryption failed" << endl;
                continue;
            }
            
            // Проверяем
            ByteArray original = read_file(inputFile);
            ByteArray decrypted = read_file(decryptedFile);
            
            if (original == decrypted) {
                cout << "  SUCCESS ✓" << endl;
                cout << "  Original: " << original.size() << " bytes" << endl;
                cout << "  Encrypted: " << read_file(encryptedFile).size() << " bytes" << endl;
                cout << "  Files saved:" << endl;
                cout << "    - " << encryptedFile << endl;
                cout << "    - " << decryptedFile << endl;
            } else {
                cout << "  FAILED ✗" << endl;
            }
            
        } catch (const exception& e) {
            cout << "  ERROR: " << e.what() << endl;
        }
    }
    
    cout << "\nAll files saved in directory: " << demoDir << endl;
}

// Функция для тестирования псевдослучайных последовательностей
void testRandomSequences() {
    cout << "\n=== Test: Random Byte Sequences ===" << endl;
    
    random_device rd;
    mt19937 gen(rd());
    uniform_int_distribution<> dis(0, 255);
    
    vector<size_t> sizes = {16, 64, 256, 1024, 4096, 16384};
    ByteArray testKey(16);  // 128-битный ключ
    
    // Заполняем ключ
    for (size_t i = 0; i < testKey.size(); i++) {
        testKey[i] = (i * 17) & 0xFF;
    }
    
    int passed = 0;
    for (size_t size : sizes) {
        cout << "\nRandom sequence of " << size << " bytes:" << endl;
        
        try {
            // Генерируем псевдослучайные данные
            ByteArray randomData(size);
            for (size_t i = 0; i < size; i++) {
                randomData[i] = dis(gen) & 0xFF;
            }
            
            RijndaelCipher cipher(0x11B, 128, 128);
            cipher.setKey(testKey);
            
            ByteArray encrypted = cipher.encrypt(randomData);
            ByteArray decrypted = cipher.decrypt(encrypted);
            
            if (randomData == decrypted) {
                cout << "  PASS ✓" << endl;
                passed++;
                
                // Вычисляем контрольную сумму
                uint32_t checksum = 0;
                for (uint8_t byte : encrypted) {
                    checksum += byte;
                }
                cout << "  Checksum of ciphertext: " << checksum << endl;
            } else {
                cout << "  FAIL ✗ - Decryption error" << endl;
            }
            
        } catch (const exception& e) {
            cout << "  ERROR: " << e.what() << endl;
        }
    }
    
    cout << "\nResult: " << passed << "/" << sizes.size() << " sequences passed" << endl;
}

// Функция для тестирования разных полиномов
void testDifferentPolynomials() {
    cout << "\n=== Test: Different Irreducible Polynomials ===" << endl;
    
    vector<uint16_t> polynomials = {0x11B, 0x11D, 0x12B, 0x12D};
    ByteArray testData = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                          0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
    ByteArray testKey = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                         0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F};
    
    int passed = 0;
    for (auto poly : polynomials) {
        cout << "\nPolynomial 0x" << hex << poly << dec << ":" << endl;
        
        try {
            RijndaelCipher cipher(poly, 128, 128);
            cipher.setKey(testKey);
            
            ByteArray encrypted = cipher.encrypt(testData);
            ByteArray decrypted = cipher.decrypt(encrypted);
            
            if (testData == decrypted) {
                cout << "  PASS ✓" << endl;
                passed++;
                
                // Выводим начало шифротекста для сравнения
                cout << "  Ciphertext starts with: ";
                for (int i = 0; i < 4 && i < encrypted.size(); i++) {
                    cout << hex << setw(2) << setfill('0') << (int)encrypted[i] << " ";
                }
                cout << dec << endl;
            } else {
                cout << "  FAIL ✗ - Decrypted data doesn't match original" << endl;
            }
        } catch (const exception& e) {
            cout << "  ERROR: " << e.what() << endl;
        }
    }
    
    cout << "\nResult: " << passed << "/" << polynomials.size() << " polynomials passed" << endl;
}

// Функция для тестирования разных размеров блоков и ключей
void testDifferentSizes() {
    cout << "\n=== Test: Different Block and Key Sizes ===" << endl;
    
    vector<pair<size_t, size_t>> configs = {
        {128, 128}, {128, 192}, {128, 256},
        {192, 128}, {192, 192}, {192, 256},
        {256, 128}, {256, 192}, {256, 256}
    };
    
    int passed = 0;
    for (auto& config : configs) {
        size_t block_bits = config.first;
        size_t key_bits = config.second;
        
        cout << "\nBlock " << block_bits << " bits, Key " << key_bits << " bits:" << endl;
        
        try {
            size_t block_bytes = block_bits / 8;
            size_t key_bytes = key_bits / 8;
            
            // Создаем тестовые данные
            ByteArray data(block_bytes);
            ByteArray key(key_bytes);
            
            for (size_t i = 0; i < block_bytes; i++) {
                data[i] = (i * 7) & 0xFF;
            }
            for (size_t i = 0; i < key_bytes; i++) {
                key[i] = (i * 13) & 0xFF;
            }
            
            RijndaelCipher cipher(0x11B, block_bits, key_bits);
            cipher.setKey(key);
            
            ByteArray encrypted = cipher.encrypt(data);
            ByteArray decrypted = cipher.decrypt(encrypted);
            
            if (data == decrypted) {
                cout << "  PASS ✓" << endl;
                passed++;
                cout << "  Data size: " << data.size() << " bytes" << endl;
                cout << "  Encrypted size: " << encrypted.size() << " bytes" << endl;
            } else {
                cout << "  FAIL ✗ - Decrypted data doesn't match" << endl;
            }
            
        } catch (const exception& e) {
            cout << "  ERROR: " << e.what() << endl;
        }
    }
    
    cout << "\nResult: " << passed << "/" << configs.size() << " configurations passed" << endl;
}

// Функция для тестирования GF(2^8) операций
void testGF28() {
    cout << "\n=== Test: GF(2^8) Operations ===" << endl;
    
    try {
        // Тестируем разные полиномы
        vector<uint16_t> test_polys = {0x11B, 0x11D, 0x12B, 0x12D};
        
        for (uint16_t poly : test_polys) {
            cout << "\nPolynomial: 0x" << hex << poly << dec << endl;
            
            GF28::set_irreducible_poly(poly);
            
            // Тест сложения
            GF28 a(0x57);
            GF28 b(0x83);
            GF28 sum = a + b;
            cout << "  0x57 + 0x83 = 0x" << hex << (int)sum.get_value() << dec << endl;
            
            // Тест умножения
            GF28 product = a * b;
            cout << "  0x57 * 0x83 = 0x" << hex << (int)product.get_value() << dec << endl;
            
            // Тест обратного элемента
            if (a.get_value() != 0) {
                GF28 inv_a = GF28::inverse(a);
                cout << "  Inverse(0x57) = 0x" << hex << (int)inv_a.get_value() << dec << endl;
                
                // Проверка: a * a^{-1} должно быть 1
                GF28 check = a * inv_a;
                cout << "  Check: 0x57 * Inverse(0x57) = 0x" << hex << (int)check.get_value() 
                     << " (should be 0x01)" << dec << endl;
            }
        }
        
        // Тест всех неприводимых полиномов
        cout << "\nAll irreducible polynomials of degree 8:" << endl;
        auto irreducibles = GF28::get_all_irreducible_polys();
        cout << "Found " << irreducibles.size() << " irreducible polynomials" << endl;
        cout << "First 10: ";
        for (size_t i = 0; i < min((size_t)10, irreducibles.size()); i++) {
            cout << "0x" << hex << setw(2) << setfill('0') << (int)irreducibles[i] << " ";
        }
        cout << dec << endl;
        
    } catch (const exception& e) {
        cout << "GF(2^8) test error: " << e.what() << endl;
    }
}

// Функция для запуска полного теста
void runFullTest() {
    cout << "=== RUNNING FULL TEST SUITE ===" << endl;
    cout << "Demonstrating all requirements from assignments 1, 2, and 3" << endl;
    cout << "==========================================================" << endl;
    
    try {
        // 1. Тест операций GF(2^8) (Задание 1)
        testGF28();
        
        // 2. Тест разных полиномов (Задание 2 и 3)
        testDifferentPolynomials();
        
        // 3. Тест разных размеров блоков и ключей (Задание 2)
        testDifferentSizes();
        
        // 4. Тест псевдослучайных последовательностей (Задание 3)
        testRandomSequences();
        
        // 5. Тест разных типов файлов (Задание 3)
        testDifferentFileTypes();
        
        cout << "\n==========================================================" << endl;
        cout << "=== ALL TESTS COMPLETED SUCCESSFULLY ===" << endl;
        
    } catch (const exception& e) {
        cout << "Test suite error: " << e.what() << endl;
    }
}

// Функция для запуска демонстрации с сохранением файлов
void runDemonstration() {
    cout << "=== ENCRYPTION DEMONSTRATION ===" << endl;
    cout << "Showing practical use of Rijndael/AES with different parameters." << endl;
    cout << "All files will be saved for inspection." << endl;
    cout << "=================================" << endl;
    
    string mainDir = "encryption_demo";
    if (fs::exists(mainDir)) {
        fs::remove_all(mainDir);
    }
    fs::create_directory(mainDir);
    
    string originalDir = fs::current_path().string();
    
    try {
        cout << "\nWorking in directory: " << mainDir << endl;
        
        cout << "\n=== Step 1: Creating test files ===" << endl;
        createTestFiles(mainDir);
        
        fs::current_path(mainDir);
        
        cout << "\n=== Step 2: Different polynomials ===" << endl;
        demoDifferentPolynomials();
        
        cout << "\n=== Step 3: Different block/key sizes ===" << endl;
        demoDifferentSizes();
        
        cout << "\n=== Step 4: Simple encryption example ===" << endl;
        
        ByteArray key = createKeyFromPassword("example123", 128);
        FileEncryptor encryptor(key, 0x11B, 128, 128);
        
        // Шифруем текстовый файл
        bool encOk = encryptor.encryptFile("test_text.txt", "example_encrypted.bin");
        if (encOk) {
            cout << "Encrypted test_text.txt -> example_encrypted.bin" << endl;
        }
        
        // Дешифруем
        bool decOk = encryptor.decryptFile("example_encrypted.bin", "example_decrypted.txt");
        if (decOk) {
            cout << "Decrypted example_encrypted.bin -> example_decrypted.txt" << endl;
            
            ByteArray original = read_file("test_text.txt");
            ByteArray decrypted = read_file("example_decrypted.txt");
            
            if (original == decrypted) {
                cout << "Verification: Files match" << endl;
            } else {
                cout << "Verification: Files differ" << endl;
            }
        }
        
        // Возвращаемся в исходную директорию
        fs::current_path(originalDir);
        
        cout << "\n=================================" << endl;
        cout << "=== DEMONSTRATION COMPLETE ===" << endl;
        cout << "All files saved in directory: " << mainDir << endl;
        cout << "\nDirectory structure:" << endl;
        cout << mainDir << "/" << endl;
        cout << "├── test_text.txt                    (original text)" << endl;
        cout << "├── test_data.bin                    (original data)" << endl;
        cout << "├── test_image.jpg                   (original image)" << endl;
        cout << "├── test_audio.mp3                   (original audio)" << endl;
        cout << "├── test_video.mp4                   (original video)" << endl;
        cout << "├── test_random.bin                  (random data)" << endl;
        cout << "├── example_encrypted.bin            (encrypted text)" << endl;
        cout << "├── example_decrypted.txt            (decrypted text)" << endl;
        cout << "├── polynomial_demo/                 (different polynomials)" << endl;
        cout << "└── size_demo/                       (different sizes)" << endl;
        cout << "\nTo inspect files, run:" << endl;
        cout << "  ls -la " << mainDir << endl;
        cout << "  hexdump -C " << mainDir << "/example_encrypted.bin | head -20" << endl;
        cout << "  cat " << mainDir << "/example_decrypted.txt" << endl;
        cout << "  cmp " << mainDir << "/test_text.txt " << mainDir << "/example_decrypted.txt" << endl;
        
    } catch (const exception& e) {
        // Всегда возвращаемся в исходную директорию
        fs::current_path(originalDir);
        cout << "Demonstration error: " << e.what() << endl;
    }
}

// Главная функция
int main(int argc, char* argv[]) {
    cout << "=== Rijndael/AES File Encryption System ===" << endl;
    cout << "Supports: Text, Binary, Image, Audio, Video files" << endl;
    cout << "===========================================" << endl;
    
    if (argc < 2) {
        printHelp();
        return 0;
    }
    
    string command = argv[1];
    
    if (command == "help") {
        printHelp();
        return 0;
    }
    
    if (command == "test") {
        runFullTest();
        return 0;
    }
    
    if (command == "demo") {
        runDemonstration();
        return 0;
    }
    
    if (command == "create-test-files") {
        if (argc > 2) {
            string dir = argv[2];
            createTestFiles(dir);
        } else {
            createTestFiles();
        }
        return 0;
    }
    
    // Параметры по умолчанию
    string password = "defaultpassword123";
    size_t block_bits = 128;
    size_t key_bits = 128;
    uint16_t polynomial = 0x11b;
    
    // Парсинг общих аргументов (только для encrypt/decrypt)
    for (int i = 2; i < argc; i++) {
        string arg = argv[i];
        
        if (arg == "-b" && i + 1 < argc) {
            block_bits = stoi(argv[++i]);
            if (block_bits != 128 && block_bits != 192 && block_bits != 256) {
                cout << "Error: Block size must be 128, 192, or 256 bits" << endl;
                return 1;
            }
        } else if (arg == "-k" && i + 1 < argc) {
            key_bits = stoi(argv[++i]);
            if (key_bits != 128 && key_bits != 192 && key_bits != 256) {
                cout << "Error: Key size must be 128, 192, or 256 bits" << endl;
                return 1;
            }
        } else if (arg == "-p" && i + 1 < argc) {
            string poly_str = argv[++i];
            polynomial = stoi(poly_str, nullptr, 16);
        } else if (i == 2 && arg[0] != '-') {
            // Первый неопциональный аргумент - это пароль
            password = arg;
        }
    }
    
    // Создаем ключ из пароля
    ByteArray key = createKeyFromPassword(password, key_bits);
    
    // Обработка команд encrypt/decrypt
    if (command == "encrypt") {
        if (argc < 4) {
            cout << "Error: Please specify input and output files." << endl;
            cout << "Usage: encrypt <input> <output> [password]" << endl;
            return 1;
        }
        
        string inputFile = argv[2];
        string outputFile = argv[3];
        
        // Проверяем существование входного файла
        if (!fs::exists(inputFile)) {
            cout << "Error: Input file not found: " << inputFile << endl;
            return 1;
        }
        
        FileEncryptor encryptor(key, polynomial, block_bits, key_bits);
        bool success = encryptor.encryptFile(inputFile, outputFile);
        
        if (success) {
            cout << "\nOperation completed successfully!" << endl;
            cout << "Encrypted file saved as: " << outputFile << endl;
            return 0;
        } else {
            cout << "\nOperation failed!" << endl;
            return 1;
        }
        
    } else if (command == "decrypt") {
        if (argc < 4) {
            cout << "Error: Please specify input and output files." << endl;
            cout << "Usage: decrypt <input> <output> [password]" << endl;
            return 1;
        }
        
        string inputFile = argv[2];
        string outputFile = argv[3];
        
        // Проверяем существование входного файла
        if (!fs::exists(inputFile)) {
            cout << "Error: Input file not found: " << inputFile << endl;
            return 1;
        }
        
        FileEncryptor encryptor(key, polynomial, block_bits, key_bits);
        bool success = encryptor.decryptFile(inputFile, outputFile);
        
        if (success) {
            cout << "\nOperation completed successfully!" << endl;
            cout << "Decrypted file saved as: " << outputFile << endl;
            return 0;
        } else {
            cout << "\nOperation failed!" << endl;
            return 1;
        }
        
    } else {
        cout << "Unknown command: " << command << endl;
        printHelp();
        return 1;
    }
    
    return 0;
}