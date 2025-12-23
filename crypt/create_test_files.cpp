#include <iostream>
#include <fstream>
#include <random>
#include <vector>
#include <filesystem>

namespace fs = std::filesystem;

void createTextFiles() {
    // Текстовые файлы
    std::ofstream text1("document.txt");
    text1 << "Конфиденциальный документ\n";
    text1 << "Содержит важную бизнес-информацию\n";
    text1 << "Дата: 2024\n";
    text1.close();

    std::ofstream text2("readme.md");
    text2 << "# Project Documentation\n\n";
    text2 << "This is a confidential project documentation.\n";
    text2 << "## Installation\n```bash\nmake install\n```\n";
    text2.close();
}

void createSourceCodeFiles() {
    std::ofstream cpp1("allocator_test.cpp");  
    cpp1 << "#include <iostream>\n";
    cpp1 << "#include \"rbtree_allocator.h\"\n\n";
    cpp1 << "int main() {\n";
    cpp1 << "    RedBlackTreeAllocator allocator;\n";
    cpp1 << "    void* ptr = allocator.allocate(1024);\n";
    cpp1 << "    std::cout << \"Memory allocated at: \" << ptr << std::endl;\n";
    cpp1 << "    allocator.deallocate(ptr);\n";
    cpp1 << "    return 0;\n";
    cpp1 << "}\n";
    cpp1.close();

    std::ofstream cpp2("rbtree_allocator.h");
    cpp2 << "#ifndef RBTREE_ALLOCATOR_H\n";
    cpp2 << "#define RBTREE_ALLOCATOR_H\n\n";
    cpp2 << "class RedBlackTreeAllocator {\n";
    cpp2 << "private:\n";
    cpp2 << "    struct Node {\n";
    cpp2 << "        void* memory_block;\n";
    cpp2 << "        size_t size;\n";
    cpp2 << "        bool is_allocated;\n";
    cpp2 << "        bool color; // RED/BLACK\n";
    cpp2 << "        Node* left, *right, *parent;\n";
    cpp2 << "    };\n\n";
    cpp2 << "    Node* root;\n\n";
    cpp2 << "public:\n";
    cpp2 << "    RedBlackTreeAllocator();\n";
    cpp2 << "    ~RedBlackTreeAllocator();\n";
    cpp2 << "    void* allocate(size_t size);\n";
    cpp2 << "    void deallocate(void* ptr);\n";
    cpp2 << "    void printMemoryMap() const;\n";
    cpp2 << "};\n\n";
    cpp2 << "#endif\n";
    cpp2.close();

    std::ofstream py1("test_allocator.py");
    py1 << "#!/usr/bin/env python3\n";
    py1 << "\"\"\"\n";
    py1 << "Test script for Red-Black Tree Allocator\n";
    py1 << "Confidential testing framework\n";
    py1 << "\"\"\"\n\n";
    py1 << "import sys\n\n";
    py1 << "class MemoryBlock:\n";
    py1 << "    def __init__(self, size):\n";
    py1 << "        self.size = size\n";
    py1 << "        self.data = bytearray(size)\n\n";
    py1 << "def test_allocation():\n";
    py1 << "    blocks = []\n";
    py1 << "    for i in range(100):\n";
    py1 << "        block = MemoryBlock(1024 * (i + 1))\n";
    py1 << "        blocks.append(block)\n";
    py1 << "    return blocks\n\n";
    py1 << "if __name__ == \"__main__\":\n";
    py1 << "    test_allocation()\n";
    py1.close();
}

void createConfigFiles() {
    std::ofstream json1("config.json");
    json1 << "{\n";
    json1 << "  \"database\": {\n";
    json1 << "    \"host\": \"localhost\",\n";
    json1 << "    \"port\": 5432,\n";
    json1 << "    \"name\": \"production_db\",\n";
    json1 << "    \"user\": \"admin\",\n";
    json1 << "    \"password\": \"secret_password_123\"\n";
    json1 << "  },\n";
    json1 << "  \"api_keys\": {\n";
    json1 << "    \"stripe\": \"sk_live_51Mn789AbCdEfGhIjKlMnOp\",\n";
    json1 << "    \"aws\": \"AKIAIOSFODNN7EXAMPLE\"\n";
    json1 << "  }\n";
    json1 << "}\n";
    json1.close();

    std::ofstream yaml1("docker-compose.yml");
    yaml1 << "version: '3.8'\n";
    yaml1 << "services:\n";
    yaml1 << "  database:\n";
    yaml1 << "    image: postgres:13\n";
    yaml1 << "    environment:\n";
    yaml1 << "      POSTGRES_DB: myapp\n";
    yaml1 << "      POSTGRES_USER: admin\n";
    yaml1 << "      POSTGRES_PASSWORD: very_secret_password\n";
    yaml1 << "    ports:\n";
    yaml1 << "      - \"5432:5432\"\n\n";
    yaml1 << "  redis:\n";
    yaml1 << "    image: redis:6-alpine\n";
    yaml1 << "    ports:\n";
    yaml1 << "      - \"6379:6379\"\n";
    yaml1.close();
}

void createBinaryFiles() {
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<uint8_t> dis(0, 255);
    
    std::ofstream audio("sample.wav", std::ios::binary);
    const char* wav_header = "RIFF----WAVEfmt ";
    audio.write(wav_header, 16);
    std::vector<uint8_t> audio_data(44100); // 1 секунда 44.1kHz
    for (auto& byte : audio_data) byte = dis(gen);
    audio.write(reinterpret_cast<const char*>(audio_data.data()), audio_data.size());
    audio.close();
    
    // Симуляция BMP изображения
    std::ofstream image("image.bmp", std::ios::binary);
    const char* bmp_header = "BM----\x00\x00\x00\x00----";
    image.write(bmp_header, 14);
    std::vector<uint8_t> image_data(1024 * 768 * 3); // 1024x768 RGB
    for (auto& byte : image_data) byte = dis(gen);
    image.write(reinterpret_cast<const char*>(image_data.data()), image_data.size());
    image.close();
    
    // Симуляция MP4 видео файла
    std::ofstream video("video.mp4", std::ios::binary);
    const char* mp4_header = "ftypmp4 ----moov";
    video.write(mp4_header, 16);
    std::vector<uint8_t> video_data(1024 * 1024); 
    for (auto& byte : video_data) byte = dis(gen);
    video.write(reinterpret_cast<const char*>(video_data.data()), video_data.size());
    video.close();
    
    // Произвольный бинарный файл
    std::ofstream binary("data.bin", std::ios::binary);
    std::vector<uint8_t> binary_data(512 * 1024); // 512KB
    for (auto& byte : binary_data) byte = dis(gen);
    binary.write(reinterpret_cast<const char*>(binary_data.data()), binary_data.size());
    binary.close();
}

void checkExistingFiles() {
    std::cout << "Checking existing files...\n";
    
    std::vector<std::string> importantFiles = {"main.cpp", "des_core.h", "des_core.cpp", 
                                              "cipher_modes.h", "cipher_modes.cpp",
                                              "file_processor.h", "file_processor.cpp"};
    
    for (const auto& file : importantFiles) {
        if (fs::exists(file)) {
            std::cout << "✓ " << file << " exists\n";
        } else {
            std::cout << "⚠ " << file << " not found\n";
        }
    }
}

int main() {
    std::cout << "Creating test files for encryption demonstration...\n";
    
    checkExistingFiles();
    
    std::cout << "\nGenerating test files...\n";
    
    createTextFiles();
    createSourceCodeFiles();
    createConfigFiles();
    createBinaryFiles();
    
    std::cout << "\nTest files created successfully!\n";
    std::cout << " - Text files: document.txt, readme.md\n";
    std::cout << " - Source code: allocator_test.cpp, rbtree_allocator.h, test_allocator.py\n";  // ИЗМЕНЕНО
    std::cout << " - Config files: config.json, docker-compose.yml\n";
    std::cout << " - Binary files: sample.wav, image.bmp, video.mp4, data.bin\n";
    
    std::cout << "\nImportant: main.cpp was preserved!\n";
    
    return 0;
}