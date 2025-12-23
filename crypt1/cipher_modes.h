#ifndef CIPHER_MODES_H
#define CIPHER_MODES_H

enum class CipherMode {
    ECB,
    CBC,
    PCBC,
    CFB,
    OFB,
    CTR,
    RANDOM_DELTA
};

enum class PaddingMode {
    ZEROS,
    ANSI_X923,
    PKCS7,
    ISO_10126
};

#endif