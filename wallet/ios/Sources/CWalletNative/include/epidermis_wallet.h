#ifndef EPIDERMIS_WALLET_H
#define EPIDERMIS_WALLET_H
#include <stdint.h>
#include <stddef.h>

typedef struct {
    uint8_t *data;
    size_t len;
    size_t capacity;
    uint32_t status;
} WalletBuffer;

WalletBuffer epidermis_wallet_generate_key(void);
WalletBuffer epidermis_wallet_call(const uint8_t *input, size_t input_len, const uint8_t *secret, size_t secret_len);
void epidermis_wallet_free(WalletBuffer value);
#endif
