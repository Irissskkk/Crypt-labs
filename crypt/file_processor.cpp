#include "file_processor.h"
#include <iostream>
#include <algorithm>

FileProcessor::FileProcessor(std::unique_ptr<ICipherMode> cipherMode)
    : cipherMode_(std::move(cipherMode)) {}

void FileProcessor::processFile(const std::string& inputPath, const std::string& outputPath, bool encrypt) {
    std::ifstream inputFile(inputPath, std::ios::binary);
    std::ofstream outputFile(outputPath, std::ios::binary);
    
    if (!inputFile) {
        throw std::runtime_error("Cannot open input file: " + inputPath);
    }
    if (!outputFile) {
        throw std::runtime_error("Cannot open output file: " + outputPath);
    }
    
    // Read entire file
    ByteArray fileData((std::istreambuf_iterator<char>(inputFile)),
                      std::istreambuf_iterator<char>());
    
    std::cout << "Processing file: " << inputPath << " (" << fileData.size() << " bytes)" << std::endl;
    std::cout << "File type: " << FileTypeDetector::detectFileType(inputPath) << std::endl;
    
    ByteArray result;
    if (encrypt) {
        result = cipherMode_->encrypt(fileData);
        std::cout << "Encrypted to: " << outputPath << " (" << result.size() << " bytes)" << std::endl;
    } else {
        result = cipherMode_->decrypt(fileData);
        std::cout << "Decrypted to: " << outputPath << " (" << result.size() << " bytes)" << std::endl;
    }
    
    outputFile.write(reinterpret_cast<const char*>(result.data()), result.size());
    
    inputFile.close();
    outputFile.close();
}

void FileProcessor::encryptFile(const std::string& inputPath, const std::string& outputPath) {
    processFile(inputPath, outputPath, true);
}

void FileProcessor::decryptFile(const std::string& inputPath, const std::string& outputPath) {
    processFile(inputPath, outputPath, false);
}

std::future<void> FileProcessor::encryptFileAsync(const std::string& inputPath, const std::string& outputPath) {
    return std::async(std::launch::async, [this, inputPath, outputPath]() {
        encryptFile(inputPath, outputPath);
    });
}

std::future<void> FileProcessor::decryptFileAsync(const std::string& inputPath, const std::string& outputPath) {
    return std::async(std::launch::async, [this, inputPath, outputPath]() {
        decryptFile(inputPath, outputPath);
    });
}

std::string FileTypeDetector::detectFileType(const std::string& filePath) {
    std::ifstream file(filePath, std::ios::binary);
    if (!file) return "Unknown";
    
    ByteArray header(8);
    file.read(reinterpret_cast<char*>(header.data()), header.size());
    file.close();
    
    // Check for common file signatures
    if (header.size() >= 3) {
        // PNG
        if (header[0] == 0x89 && header[1] == 'P' && header[2] == 'N' && header[3] == 'G')
            return "PNG Image";
        // JPEG
        if (header[0] == 0xFF && header[1] == 0xD8 && header[2] == 0xFF)
            return "JPEG Image";
        // GIF
        if (header[0] == 'G' && header[1] == 'I' && header[2] == 'F')
            return "GIF Image";
        // PDF
        if (header[0] == '%' && header[1] == 'P' && header[2] == 'D' && header[3] == 'F')
            return "PDF Document";
        // ZIP (also MP3, DOCX, etc)
        if (header[0] == 0x50 && header[1] == 0x4B && header[2] == 0x03 && header[3] == 0x04)
            return "ZIP Archive";
        // MP3
        if (header[0] == 0xFF && (header[1] & 0xE0) == 0xE0)
            return "MP3 Audio";
        // WAV
        if (header[0] == 'R' && header[1] == 'I' && header[2] == 'F' && header[3] == 'F')
            return "WAV Audio";
    }
    
    if (isTextFile(filePath)) {
        return "Text File";
    }
    
    return "Binary File";
}

bool FileTypeDetector::isTextFile(const std::string& filePath) {
    std::ifstream file(filePath);
    if (!file) return false;
    
    char c;
    int nonPrintable = 0;
    int total = 0;
    
    while (file.get(c) && total < 1000) {
        if ((c < 32 || c > 126) && c != '\n' && c != '\r' && c != '\t') {
            nonPrintable++;
        }
        total++;
    }
    
    return (total == 0) || (static_cast<double>(nonPrintable) / total < 0.05);
}

bool FileTypeDetector::isImageFile(const std::string& filePath) {
    std::string type = detectFileType(filePath);
    return type.find("Image") != std::string::npos;
}

bool FileTypeDetector::isAudioFile(const std::string& filePath) {
    std::string type = detectFileType(filePath);
    return type.find("Audio") != std::string::npos;
}

bool FileTypeDetector::isVideoFile(const std::string& filePath) {
    // Simple extension-based detection
    std::string ext = filePath.substr(filePath.find_last_of(".") + 1);
    std::transform(ext.begin(), ext.end(), ext.begin(), ::tolower);
    
    return ext == "mp4" || ext == "avi" || ext == "mkv" || ext == "mov";
}