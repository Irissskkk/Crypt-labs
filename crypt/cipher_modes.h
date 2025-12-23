#ifndef CIPHER_MODES_H
#define CIPHER_MODES_H

#include "interfaces.h"
#include "des_core.h"
#include <memory>

enum class CipherModeType {
    ECB, CBC, CFB, OFB, CTR
};

class Padding {
public:
    static ByteArray addPadding(const ByteArray& data, size_t blockSize);
    static ByteArray removePadding(const ByteArray& data);
};

class ECBMode : public ICipherMode {
private:
    std::unique_ptr<IBlockCipher> cipher_;
    
public:
    ECBMode(std::unique_ptr<IBlockCipher> cipher);
    ByteArray encrypt(const ByteArray& data) override;
    ByteArray decrypt(const ByteArray& data) override;
    void setIV(const ByteArray& /* iv */) override {} 
};

class CBCMode : public ICipherMode {
private:
    std::unique_ptr<IBlockCipher> cipher_;
    ByteArray iv_;
    
public:
    CBCMode(std::unique_ptr<IBlockCipher> cipher, const ByteArray& iv);
    ByteArray encrypt(const ByteArray& data) override;
    ByteArray decrypt(const ByteArray& data) override;
    void setIV(const ByteArray& iv) override;
};

class CFBMode : public ICipherMode {
private:
    std::unique_ptr<IBlockCipher> cipher_;
    ByteArray iv_;
    
public:
    CFBMode(std::unique_ptr<IBlockCipher> cipher, const ByteArray& iv);
    ByteArray encrypt(const ByteArray& data) override;
    ByteArray decrypt(const ByteArray& data) override;
    void setIV(const ByteArray& iv) override;
};

class OFBMode : public ICipherMode {
private:
    std::unique_ptr<IBlockCipher> cipher_;
    ByteArray iv_;
    
public:
    OFBMode(std::unique_ptr<IBlockCipher> cipher, const ByteArray& iv);
    ByteArray encrypt(const ByteArray& data) override;
    ByteArray decrypt(const ByteArray& data) override;
    void setIV(const ByteArray& iv) override;
};

class CTRMode : public ICipherMode {
private:
    std::unique_ptr<IBlockCipher> cipher_;
    ByteArray counter_;
    
    void incrementCounter();
    
public:
    CTRMode(std::unique_ptr<IBlockCipher> cipher, const ByteArray& counter);
    ByteArray encrypt(const ByteArray& data) override;
    ByteArray decrypt(const ByteArray& data) override;
    void setIV(const ByteArray& iv) override;
};

class CipherModeFactory {
public:
    static std::unique_ptr<ICipherMode> createMode(
        CipherModeType mode,
        std::unique_ptr<IBlockCipher> cipher,
        const ByteArray& iv = ByteArray(8, 0)
    );
};

#endif