#include <iostream>
#include <vector>
#include <string>
#include <thread>
#include <future>
#include <fstream>
#include <atomic>
#include <queue>
#include <mutex>
#include <condition_variable>
#include <memory>
#include <random>
#include <cstdlib>
#include <ctime>

class RC4 {
private:
    std::vector<unsigned char> S;
    size_t i, j;

    void KSA(const std::vector<unsigned char>& key) {
        S.resize(256);
        for (size_t k = 0; k < 256; k++) {
            S[k] = static_cast<unsigned char>(k);
        }
        
        j = 0;
        for (size_t k = 0; k < 256; k++) {
            j = (j + S[k] + key[k % key.size()]) % 256;
            std::swap(S[k], S[j]);
        }
        
        i = j = 0;
    }

    unsigned char PRGA() {
        i = (i + 1) % 256;
        j = (j + S[i]) % 256;
        std::swap(S[i], S[j]);
        return S[(S[i] + S[j]) % 256];
    }

public:
    RC4(const std::vector<unsigned char>& key) {
        KSA(key);
    }

    std::vector<unsigned char> process(const std::vector<unsigned char>& data) {
        std::vector<unsigned char> result;
        result.reserve(data.size());
        
        for (unsigned char byte : data) {
            result.push_back(byte ^ PRGA());
        }
        
        return result;
    }

    void reset(const std::vector<unsigned char>& key) {
        KSA(key);
    }
};

class AsyncFileProcessor {
private:
    std::queue<std::pair<std::string, std::string>> taskQueue;
    mutable std::mutex queueMutex; // Добавлено mutable
    std::condition_variable condition;
    std::vector<std::thread> workers;
    std::atomic<bool> stopFlag;
    std::atomic<int> activeTasks;
    size_t chunkSize;

    void workerThread(const std::vector<unsigned char>& key, bool encrypt) {
        while (true) {
            std::pair<std::string, std::string> task;
            
            {
                std::unique_lock<std::mutex> lock(queueMutex);
                condition.wait(lock, [this]() { 
                    return !taskQueue.empty() || stopFlag.load(); 
                });
                
                if (stopFlag.load() && taskQueue.empty()) {
                    return;
                }
                
                if (!taskQueue.empty()) {
                    task = taskQueue.front();
                    taskQueue.pop();
                    activeTasks++;
                } else {
                    continue;
                }
            }
            
            // Обработка задачи
            try {
                processFile(task.first, task.second, key);
                std::cout << "Обработан файл: " << task.first << " -> " << task.second << std::endl;
            } catch (const std::exception& e) {
                std::cerr << "Ошибка обработки файла " << task.first << ": " << e.what() << std::endl;
            }
            
            activeTasks--;
        }
    }

    void processFile(const std::string& inputPath, const std::string& outputPath, 
                    const std::vector<unsigned char>& key) {
        std::ifstream inputFile(inputPath, std::ios::binary);
        if (!inputFile) {
            throw std::runtime_error("Не удалось открыть входной файл: " + inputPath);
        }
        
        std::ofstream outputFile(outputPath, std::ios::binary);
        if (!outputFile) {
            throw std::runtime_error("Не удалось создать выходной файл: " + outputPath);
        }
        
        RC4 rc4(key);
        std::vector<unsigned char> buffer(chunkSize);
        
        while (inputFile.read(reinterpret_cast<char*>(buffer.data()), chunkSize) || inputFile.gcount() > 0) {
            size_t bytesRead = static_cast<size_t>(inputFile.gcount());
            if (bytesRead < chunkSize) {
                buffer.resize(bytesRead);
            }
            
            auto processed = rc4.process(buffer);
            outputFile.write(reinterpret_cast<const char*>(processed.data()), processed.size());
            
            if (!outputFile) {
                throw std::runtime_error("Ошибка записи в файл: " + outputPath);
            }
        }
        
        inputFile.close();
        outputFile.close();
    }

public:
    AsyncFileProcessor(size_t numThreads = 0, size_t chunkSize = 4096) 
        : stopFlag(false), activeTasks(0), chunkSize(chunkSize) {
        
        if (numThreads == 0) {
            numThreads = std::thread::hardware_concurrency();
            if (numThreads == 0) {
                numThreads = 2; // Минимум 2 потока
            }
        }
        
        workers.reserve(numThreads);
    }

    ~AsyncFileProcessor() {
        stop();
    }

    void start(const std::vector<unsigned char>& key, bool encrypt = true) {
        stopFlag = false;
        
        for (size_t i = 0; i < workers.capacity(); i++) {
            workers.emplace_back(&AsyncFileProcessor::workerThread, this, key, encrypt);
        }
    }

    void addTask(const std::string& inputFile, const std::string& outputFile) {
        {
            std::lock_guard<std::mutex> lock(queueMutex);
            taskQueue.emplace(inputFile, outputFile);
        }
        condition.notify_one();
    }

    void waitForCompletion() {
        while (true) {
            {
                std::lock_guard<std::mutex> lock(queueMutex);
                if (taskQueue.empty() && activeTasks == 0) {
                    break;
                }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }

    void stop() {
        stopFlag = true;
        condition.notify_all();
        
        for (auto& worker : workers) {
            if (worker.joinable()) {
                worker.join();
            }
        }
        
        workers.clear();
        
        // Очистка очереди
        std::queue<std::pair<std::string, std::string>> empty;
        std::swap(taskQueue, empty);
    }

    size_t getQueueSize() const {
        std::lock_guard<std::mutex> lock(queueMutex);
        return taskQueue.size();
    }

    int getActiveTasks() const {
        return activeTasks.load();
    }
};

// Вспомогательные функции
std::vector<unsigned char> stringToKey(const std::string& password) {
    return std::vector<unsigned char>(password.begin(), password.end());
}

// Альтернативная реализация генерации случайного ключа без std::random_device
std::vector<unsigned char> generateRandomKey(size_t length = 16) {
    std::vector<unsigned char> key(length);
    
    // Используем time-based seed как fallback
    static bool seeded = false;
    if (!seeded) {
        std::srand(static_cast<unsigned int>(std::time(nullptr)));
        seeded = true;
    }
    
    for (size_t i = 0; i < length; i++) {
        key[i] = static_cast<unsigned char>(std::rand() % 256);
    }
    return key;
}

// Версия с std::random_device для современных компиляторов
std::vector<unsigned char> generateRandomKeyModern(size_t length = 16) {
    std::vector<unsigned char> key(length);
    
    try {
        std::random_device rd;
        for (size_t i = 0; i < length; i++) {
            key[i] = static_cast<unsigned char>(rd() % 256);
        }
    } catch (const std::exception&) {
        // Fallback на time-based seed
        return generateRandomKey(length);
    }
    
    return key;
}

void saveKeyToFile(const std::vector<unsigned char>& key, const std::string& filename) {
    std::ofstream file(filename, std::ios::binary);
    if (!file) {
        throw std::runtime_error("Не удалось создать файл для ключа: " + filename);
    }
    file.write(reinterpret_cast<const char*>(key.data()), key.size());
}

std::vector<unsigned char> loadKeyFromFile(const std::string& filename) {
    std::ifstream file(filename, std::ios::binary);
    if (!file) {
        throw std::runtime_error("Не удалось открыть файл с ключом: " + filename);
    }
    
    file.seekg(0, std::ios::end);
    size_t size = static_cast<size_t>(file.tellg());
    file.seekg(0, std::ios::beg);
    
    std::vector<unsigned char> key(size);
    file.read(reinterpret_cast<char*>(key.data()), size);
    return key;
}

// Демонстрация работы с RC4
void demonstrateRC4() {
    std::cout << "Демонстрация работы RC4:" << std::endl;
    
    std::string testData = "Hello, World! This is RC4 encryption test.";
    std::vector<unsigned char> data(testData.begin(), testData.end());
    
    auto key = generateRandomKey(16);
    
    RC4 rc4_encrypt(key);
    auto encrypted = rc4_encrypt.process(data);
    
    RC4 rc4_decrypt(key);
    auto decrypted = rc4_decrypt.process(encrypted);
    
    std::string decryptedStr(decrypted.begin(), decrypted.end());
    
    std::cout << "Исходные данные: " << testData << std::endl;
    std::cout << "Расшифрованные данные: " << decryptedStr << std::endl;
    std::cout << "Совпадение: " << (testData == decryptedStr ? "ДА" : "НЕТ") << std::endl;
}

// Функция для создания тестового файла
void createTestFile(const std::string& filename, const std::string& content) {
    std::ofstream file(filename);
    if (file) {
        file << content;
        std::cout << "Создан тестовый файл: " << filename << std::endl;
    }
}

// Пример использования
int main() {
    std::cout << "=== Асинхронный RC4 шифровальщик файлов ===" << std::endl;
    
    try {
        // Создаем тестовый файл
        createTestFile("test_file.txt", "Это тестовый файл для демонстрации работы RC4 шифрования.\nСодержимое файла будет зашифровано и затем расшифровано.");
        
        // Демонстрация работы алгоритма
        demonstrateRC4();
        std::cout << std::endl;
        
        // Генерация ключа
        auto key = generateRandomKey(32);
        saveKeyToFile(key, "rc4_key.bin");
        std::cout << "Ключ сохранен в файл: rc4_key.bin" << std::endl;
        
        // Создание асинхронного процессора
        AsyncFileProcessor processor(2, 8192); // 2 потока, chunk size 8KB
        
        // Запуск в режиме шифрования
        processor.start(key, true);
        
        // Добавление задач на шифрование
        std::cout << "Добавление задач в очередь..." << std::endl;
        
        processor.addTask("test_file.txt", "test_file_encrypted.rc4");
        
        std::cout << "Задачи в очереди: " << processor.getQueueSize() << std::endl;
        std::cout << "Активных задач: " << processor.getActiveTasks() << std::endl;
        std::cout << "Шифрование..." << std::endl;
        
        // Ожидание завершения
        processor.waitForCompletion();
        std::cout << "Шифрование завершено!" << std::endl;
        
        // Остановка процессора
        processor.stop();
        
        // Перезапуск в режиме дешифрования
        auto loadedKey = loadKeyFromFile("rc4_key.bin");
        processor.start(loadedKey, false);
        
        // Добавление задач на дешифрование
        std::cout << "Дешифрование..." << std::endl;
        processor.addTask("test_file_encrypted.rc4", "test_file_decrypted.txt");
        
        processor.waitForCompletion();
        std::cout << "Дешифрование завершено!" << std::endl;
        
        processor.stop();
        
        // Проверка результата
        std::ifstream original("test_file.txt");
        std::ifstream decrypted("test_file_decrypted.txt");
        
        if (original && decrypted) {
            std::string originalContent((std::istreambuf_iterator<char>(original)), 
                                      std::istreambuf_iterator<char>());
            std::string decryptedContent((std::istreambuf_iterator<char>(decrypted)), 
                                       std::istreambuf_iterator<char>());
            
            if (originalContent == decryptedContent) {
                std::cout << "Проверка пройдена: исходный и расшифрованный файлы идентичны!" << std::endl;
            } else {
                std::cout << "Ошибка: файлы различаются!" << std::endl;
            }
        }
        
    } catch (const std::exception& e) {
        std::cerr << "Ошибка: " << e.what() << std::endl;
        return 1;
    }
    
    std::cout << "Все операции завершены успешно!" << std::endl;
    return 0;
}