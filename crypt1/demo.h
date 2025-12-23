#ifndef DEMO_H
#define DEMO_H

#include <vector>
#include <string>
#include <cstdint>

class Demo {
public:
    static void demonstrateAll();
    static void demonstrateBitPermutation();
    static void demonstrateDES();
    static void demonstrateDEAL();
    static void demonstrateWithFiles();
    static void demonstrateWithDifferentModes();

private:
    static std::vector<uint8_t> generateRandomData(size_t size);
    static void printHex(const std::vector<uint8_t>& data);
    static void printHex(const std::vector<uint8_t>& data, size_t bytes_per_line);
    static void testEncryptionDecryption(ISymmetricAlgorithm& algo, const std::vector<uint8_t>& test_data);
    static void encryptDecryptFile(const std::string& input_file, 
                                  const std::string& encrypted_file,
                                  const std::string& decrypted_file,
                                  ISymmetricAlgorithm& algo,
                                  CipherMode mode,
                                  PaddingMode padding);
};

#endif