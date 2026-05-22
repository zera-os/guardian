#pragma once

#include <string>

inline const std::string MANAGE_BRIDGE_PAYLOAD_KEY = "manage_bridge_payload";
inline const std::string DB_DIRECTORY = "/data/database/";
inline const std::string KEYPAIR_JSON_PATH = "/data/config/keypair.json";
inline const std::string EMPTY_KEY = "";
inline const std::string SOLANA_CONTRACT_KEY = "solana_contract_key";
inline const std::string ZERA_CONTRACT_KEY = "zera_contract_key";
inline const std::string SOL_MINT_ID = "So11111111111111111111111111111111111111111";
inline const std::string WRAPPED_SOL_MINT_ID = "So11111111111111111111111111111111111111112";
inline const std::string USDC_MINT_ID = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
inline const std::string ZERA_BRIDGE_TOKEN_V1_PROGRAM_ID = "WrapZ8f88HR8waSp7wR8Vgc68z4hKj3p3i2b81oeSxR";
inline const std::string ZERA_BRIDGE_CORE_PROGRAM_ID = "zera3giq7oM9QJaD6mY1ajGmakv9TZcax5Giky99HD8";

inline const std::string PRICE_DATA_KEY = "price_data";
inline const std::string SOLANA_BRIDGE_TOKEN = "SOLANA_BRIDGE_TOKEN";
inline const std::string SOLANA_BRIDGE_TOKEN_2022 = "SOLANA_BRIDGE_TOKEN_2022";
inline const std::string SOLANA_BRIDGE_GOV = "SOLANA_BRIDGE_GOV";
inline const std::string ZERA_SMART_CONTRACT_NAME = "zera_bridge_proxy";
inline const std::string ALL_GUARDIAN_AUTH_KEY = "all_guardian_auth";

inline const uint64_t USD_MULTIPLIER = 1000000000; // to handle 9 decimal places
inline const uint64_t minimum_liquidity = 25000 * USD_MULTIPLIER; // $25,000 minimum liquidity
const unsigned long long ZERA_SMART_CONTRACT_INSTANCE = 1;

