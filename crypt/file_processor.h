#ifndef FILE_PROCESSOR_H
#define FILE_PROCESSOR_H

#include "interfaces.h"
#include "cipher_modes.h"
#include <fstream>
#include <future>

class FileProcessor : public IFileProcessor {
private:
    std::unique_ptr<ICipherMode> cipherMode_;
    
public:
    FileProcessor(std::unique_ptr<ICipherMode> cipherMode);
    
    void encryptFile(const std::string& inputPath, const std::string& outputPath) override;
    void decryptFile(const std::string& inputPath, const std::string& outputPath) override;
    
    std::future<void> encryptFileAsync(const std::string& inputPath, const std::string& outputPath);
    std::future<void> decryptFileAsync(const std::string& inputPath, const std::string& outputPath);
    
private:
    void processFile(const std::string& inputPath, const std::string& outputPath, bool encrypt);
};

class FileTypeDetector {
public:
    static std::string detectFileType(const std::string& filePath);
    static bool isTextFile(const std::string& filePath);
    static bool isImageFile(const std::string& filePath);
    static bool isAudioFile(const std::string& filePath);
    static bool isVideoFile(const std::string& filePath);
};

#endif