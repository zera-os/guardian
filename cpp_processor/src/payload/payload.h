#pragma once

#include "guardian.pb.h"

class payload {
    public:
    static void process_solana_payload(zera_guardian::SolanaPayload& payload, std::vector<uint8_t>& hash, const std::string& txn_hash, const uint64_t timestamp);
    static void process_zera_payload(zera_guardian::ZeraPayload& payload, std::vector<uint8_t>& hash, const std::string& txn_signature);
    static void process_solana_register_payload(zera_guardian::SolanaPayload& payload, std::vector<uint8_t>& hash, const std::string& tx_signature, zera_guardian::PriceData& price_data);
    // For create_wrapped and mint_wrapped payloads that need price consensus from Zera validator
    static void process_solana_wrapped_payload(zera_guardian::SolanaPayload& payload, std::vector<uint8_t>& hash, const std::string& txn_hash, const uint64_t timestamp, zera_guardian::PriceData& price_data);
    static void store_payload(const std::string &txn_hash, zera_guardian::SolanaPayload &payload);
    static void store_payload(const std::string &tx_signature, zera_guardian::ZeraPayload &payload);
};
