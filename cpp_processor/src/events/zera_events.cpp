#include "events.h"
#include "db_base.h"
#include "const.h"
#include "guardian.pb.h"
#include "txn_client.h"
#include "hashing.h"
#include "signatures.h"
#include "payload.h"
#include "encoding.h"
#include "metadata_program.h"
#include <sstream>
#include <mutex>
#include "grpc_client.h"
#include "zera_api.pb.h"

extern "C" bool check_is_token_2022(const char* http_url, const char* mint_address);

namespace
{
    // Mutex to synchronize guardian update processing from both Solana and Zera chains
    static std::mutex guardian_update_mutex;
    static std::vector<uint8_t> push_u16_le(uint16_t x)
    {
        std::vector<uint8_t> out;
        out.push_back(static_cast<uint8_t>(x & 0xFF));
        out.push_back(static_cast<uint8_t>((x >> 8) & 0xFF));
        return out;
    }

    static std::vector<uint8_t> push_u64_le(uint64_t x)
    {
        std::vector<uint8_t> out;
        for (int i = 0; i < 8; ++i)
        {
            out.push_back(static_cast<uint8_t>(x >> (8 * i)));
        }
        return out;
    }
    static inline std::string trim(const std::string &s)
    {
        size_t a = 0, b = s.size();
        while (a < b && std::isspace(static_cast<unsigned char>(s[a])))
            ++a;
        while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1])))
            --b;
        return s.substr(a, b - a);
    }
    void ExtractVectorKeyValues(const std::vector<std::string> &text,
                             std::vector<std::string> &keys,
                             std::vector<std::string> &values)
    {
        keys.clear();
        values.clear();

        for (const std::string &item : text)
        {
            size_t colon = item.find(':');

            if (colon == std::string::npos)
            {
                if (!item.empty())
                {
                    keys.push_back("event");
                    values.push_back(item);
                }
            }
            else
            {
                std::string key = trim(item.substr(0, colon));
                std::string val = trim(item.substr(colon + 1));
                keys.push_back(key);
                values.push_back(val);
            }
        }
    }

    void ExtractResKeyValues(const std::string &text,
                             std::vector<std::string> &keys,
                             std::vector<std::string> &values)
    {
        keys.clear();
        values.clear();
        const std::string start = "[res]";
        const std::string end = "[end]";
        size_t pos = 0;

        while (true)
        {
            size_t a = text.find(start, pos);
            if (a == std::string::npos)
                break;
            a += start.size();
            size_t b = text.find(end, a);
            if (b == std::string::npos)
                break;

            std::string item = trim(text.substr(a, b - a));
            size_t colon = item.find(':');

            if (colon == std::string::npos)
            {
                if (!item.empty())
                {
                    keys.push_back("event");
                    values.push_back(item);
                }
            }
            else
            {
                std::string key = trim(item.substr(0, colon));
                std::string val = trim(item.substr(colon + 1));
                keys.push_back(key);
                values.push_back(val);
            }
            pos = b + end.size();
        }
    }

    void process_guardian_update_solana(const std::vector<std::string> &keys, const std::vector<std::string> &values, const std::string txn_hash, const uint64_t timestamp)
    {
        // Lock mutex to prevent race conditions with process_guardian_update_zera
        std::lock_guard<std::mutex> lock(guardian_update_mutex);

        zera_guardian::GuardianUpdateState guardian_update_state;
        std::string key;

        for (int i = 0; i < keys.size(); i++)
        {
            if (keys[i] == "guardian_keys")
            {
                guardian_update_state.set_guardian_keys(values[i]);
            }
            else if (keys[i] == "threshold")
            {
                // validate threshold is a number
                if (!std::all_of(values[i].begin(), values[i].end(), ::isdigit))
                {
                    std::cout << "Threshold is not a number" << std::endl;
                    return;
                }
                uint32_t threshold = std::stoi(values[i]);
                guardian_update_state.set_threshold(threshold);
            }
            else if (keys[i] == "timestamp")
            {
                key = values[i];
            }
            std::cout << keys[i] << ": " << values[i] << std::endl;
        }

        std::string guardian_state;
        if (db_guardian_update::get_single(key, guardian_state))
        {
            events::update_guardian_keys(keys, values, txn_hash, timestamp);
        }
        else
        {
            guardian_update_state.set_timestamp(timestamp);
            guardian_update_state.set_txn_hash(txn_hash);
            db_guardian_update::store_single(key, guardian_update_state.SerializeAsString());
        }
    }

    void process_guardian_update_zera(const std::vector<std::string> &keys, const std::vector<std::string> &values)
    {
        // Lock mutex to prevent race conditions with process_guardian_update_solana
        std::lock_guard<std::mutex> lock(guardian_update_mutex);

        std::string key;

        for (int i = 0; i < keys.size(); i++)
        {

            if (keys[i] == "timestamp")
            {
                key = values[i];
            }
            std::cout << keys[i] << ": " << values[i] << std::endl;
        }

        zera_guardian::GuardianUpdateState guardian_update_state;
        std::string guardian_state;
        if (db_guardian_update::get_single(key, guardian_state))
        {
            guardian_update_state.ParseFromString(guardian_state);
            std::vector<std::string> guardian_keys;
            std::vector<std::string> guardian_values;

            guardian_keys.push_back("guardian_keys");
            guardian_keys.push_back("threshold");
            guardian_keys.push_back("timestamp");
            guardian_values.push_back(guardian_update_state.guardian_keys());
            guardian_values.push_back(std::to_string(guardian_update_state.threshold()));
            guardian_values.push_back(key);

            events::update_guardian_keys(guardian_keys, guardian_values, guardian_update_state.txn_hash(), guardian_update_state.timestamp());

            db_guardian_update::remove_single(key);
        }
        else
        {
            db_guardian_update::store_single(key, guardian_update_state.SerializeAsString());
        }
    }
}

void events::process_zera_events(const zera_api::SmartContractEventsResponse *request)
{

    std::vector<std::string> event_data(request->event_data().begin(), request->event_data().end());
    std::vector<std::string> keys;
    std::vector<std::string> values;

    ExtractVectorKeyValues(event_data, keys, values);

    if (keys.size() == 0 || values.size() == 0)
    {
        std::cout << "No keys or values found in event data" << std::endl;
        return;
    }

    if (keys[0] != "EVENT")
    {
        std::cout << "Event type not found in event data" << std::endl;
        return;
    }

    EventType event_type = GetEventType(values[0]);

    std::string txn_hash = request->txn_hash();

    if (db_guardians_payloads::exist(txn_hash) || db_payloads::exist(txn_hash))
    {
        std::cout << "Payload already processed" << std::endl;
        return;
    }

    if (event_type == EventType::SEND_NATIVE_ZERA_TO_SOLANA)
    {
        std::cout << "Sending native zera to solana" << std::endl;
        send_native_zera_to_solana(keys, values, txn_hash, request->timestamp().seconds());
    }
    else if (event_type == EventType::RELEASE_NATIVE_SOLANA_TO_SOLANA)
    {
        std::cout << "Sending solana to solana" << std::endl;
        release_native_solana_to_solana(keys, values, txn_hash, request->timestamp().seconds());
    }
    else if (event_type == EventType::UPDATE_TOKEN_BRIDGE)
    {
        std::cout << "Upgrading token bridge" << std::endl;
        upgrade_token_bridge(keys, values, txn_hash, request->timestamp().seconds(), true);
    }
    else if (event_type == EventType::UPDATE_CORE_BRIDGE)
    {
        std::cout << "Updating core bridge" << std::endl;
        upgrade_token_bridge(keys, values, txn_hash, request->timestamp().seconds(), false);
    }
    else if (event_type == EventType::PAUSE_BRIDGE)
    {
        std::cout << "Pausing bridge" << std::endl;
        pause_bridge(keys, values, txn_hash, request->timestamp().seconds());
    }
    else if (event_type == EventType::UPDATE_GUARDIAN_KEYS)
    {
        std::cout << "Updating guardian keys" << std::endl;
        process_guardian_update_solana(keys, values, txn_hash, request->timestamp().seconds());
        // update_guardian_keys(keys, values, txn_hash, request->timestamp().seconds());
    }
    else if (event_type == EventType::GUARDIAN_STATE_UPDATED)
    {
        process_guardian_update_zera(keys, values);
        std::cout << "Guardian state updated" << std::endl;
    }

    std::cout << "Event data processed" << std::endl;
}

// This function is called when someone on the zera network sends native zera tokens to zera network bridge smart contract to be bridged to the solana network
// Steps:
// 1. Parse the event data to get the amount of the native zera tokens to be bridged
// 2. Get the solana address to which the tokens will be bridged
// 3. Get the denomination of the tokens to be bridged
// 4. Get the contract id of the tokens to be bridged
// 5. Get the token id of the tokens to be bridged
// 6. Get the token account of the tokens to be bridged

void events::update_guardian_keys(const std::vector<std::string> &keys, const std::vector<std::string> &values, const std::string txn_hash, const uint64_t timestamp)
{
    std::string guardian_keys;
    std::string threshold;

    for (int i = 0; i < keys.size(); i++)
    {
        std::cout << keys[i] << ": " << values[i] << std::endl;
        if (keys[i] == "guardian_keys")
        {
            guardian_keys = values[i];
        }
        else if (keys[i] == "threshold")
        {
            threshold = values[i];
        }
    }

    if (guardian_keys.empty() || threshold.empty())
    {
        std::cout << "Missing required fields" << std::endl;
        return;
    }

    std::vector<std::string> guardian_keys_vector;

    std::stringstream ss(guardian_keys);
    std::string key;
    while (std::getline(ss, key, '|'))
    {
        guardian_keys_vector.push_back(key);
    }

    std::cout << "Updated guardian keys: " << guardian_keys_vector.size() << " keys" << std::endl;
    std::cout << "Threshold string: '" << threshold << "' (length: " << threshold.length() << ")" << std::endl;

    // Validate and parse threshold
    int threshold_int;
    try
    {
        threshold_int = std::stoi(threshold);
        std::cout << "Threshold value: " << threshold_int << std::endl;
    }
    catch (const std::invalid_argument &e)
    {
        std::cerr << "❌ ERROR: Invalid threshold value - not a number: '" << threshold << "'" << std::endl;
        return;
    }
    catch (const std::out_of_range &e)
    {
        std::cerr << "❌ ERROR: Threshold value out of range: '" << threshold << "'" << std::endl;
        return;
    }

    zera_guardian::SolanaUpdateGuardianKeysPayload update_guardian_keys_payload;

    for (int i = 0; i < guardian_keys_vector.size(); i++)
    {
        update_guardian_keys_payload.add_guardian_keys(guardian_keys_vector[i]);
    }

    update_guardian_keys_payload.set_threshold(threshold_int);
    update_guardian_keys_payload.set_txn_hash(txn_hash);

    // threshhold need to be uint8_t
    uint8_t threshold_uint8 = static_cast<uint8_t>(threshold_int);

    auto hash = Hashing::build_update_guardian_keys_hash(guardian_keys_vector, threshold_uint8, txn_hash, timestamp);

    auto hash_hex = to_hex(hash);

    zera_guardian::SolanaPayload solana_payload;
    solana_payload.set_signed_hash(hash_hex);
    solana_payload.mutable_update_guardian_keys_payload()->CopyFrom(update_guardian_keys_payload);
    // solana_payload.mutable_timestamp()->set_seconds(timestamp);

    payload::process_solana_payload(solana_payload, hash, txn_hash, timestamp);

    std::cout << "Updated guardian keys hash: " << hash_hex << std::endl;
}
void events::send_native_zera_to_solana(const std::vector<std::string> &keys, const std::vector<std::string> &values, const std::string txn_hash, const uint64_t timestamp)
{

    std::string contract_id;
    std::string amount;
    std::string solana_address;
    std::string nonce;
    std::string mint_id;
    std::string zera_address;

    for (int i = 0; i < keys.size(); i++)
    {
        std::cout << keys[i] << ": " << values[i] << std::endl;

        if (keys[i] == "contract_id")
        {
            contract_id = values[i];
        }
        else if (keys[i] == "amount")
        {
            amount = values[i];
        }
        else if (keys[i] == "solana_address")
        {
            solana_address = values[i];
        }
        else if (keys[i] == "nonce")
        {
            nonce = values[i];
        }
        else if (keys[i] == "zera_address")
        {
            zera_address = values[i];
        }
    }

    if (contract_id.empty() || amount.empty() || solana_address.empty() || !events::check_solana_account(solana_address))
    {
        std::cout << "Missing required fields or Invalid Solana address" << std::endl;

        std::vector<std::string> keys;
        std::vector<std::string> values;

        keys.push_back("zera_contract_id");
        keys.push_back("amount");
        keys.push_back("recipient");
        values.push_back(contract_id);
        values.push_back(amount);
        values.push_back(zera_address);
        events::release_native_zera_to_zera(keys, values, txn_hash);
        return;
    }

    std::string contract_data;

    if (!db_contracts::get_single(contract_id, contract_data) && contract_id != "$ZRA+0000")
    {
        std::cout << "Contract not found, creating new contract" << std::endl;
        db_contracts::store_single(contract_id, "1");
        create_wrapped_zera_to_solana(contract_id, amount, solana_address, zera_address, txn_hash, timestamp);
    }
    else
    {
        mint_native_zera_to_solana(contract_id, amount, solana_address, zera_address, txn_hash, timestamp);
    }
}

void events::create_wrapped_zera_to_solana(const std::string contract_id, const std::string amount, const std::string solana_address, const std::string zera_address, const std::string txn_hash, const uint64_t timestamp)
{
    zera_txn::InstrumentContract contract = TXNClient::GetContract(contract_id);

    if (contract.contract_id().empty())
    {
        std::cout << "Contract not found" << std::endl;
        return;
    }
    uint64_t usd_amount = 0;
    uint64_t liquidity_usd = 0;

    GrpcClient::TokenPriceRequest(contract_id, usd_amount, liquidity_usd);

    if (usd_amount == 0 && contract_id != "$ZRA+0000")
    {
        std::cout << "Failed to get USD price for contract id: " << contract_id << ", send refund" << std::endl;
        std::vector<std::string> keys;
        std::vector<std::string> values;

        keys.push_back("zera_contract_id");
        keys.push_back("amount");
        keys.push_back("recipient");
        values.push_back(contract_id);
        values.push_back(amount);
        values.push_back(zera_address);
        events::release_native_zera_to_zera(keys, values, txn_hash);

        return;
    }

    // Hardcode usd amount for native zera tokens for now
    liquidity_usd = 10000000000000000;
    // Calculate tier based on liquidity
    uint8_t tier = 1;

    // Create PriceData for guardian consensus
    zera_guardian::PriceData price_data;
    price_data.set_usd_price(usd_amount);
    price_data.set_liquidity(liquidity_usd);
    // For Zera validator prices, we use current timestamp as block_id since there's no Jupiter block
    price_data.set_jupiter_block_id(timestamp);
    price_data.set_jupiter_timestamp(timestamp);

    zera_guardian::SolanaContractPayload contract_payload;

    std::string uri = "";
    for (auto kvp : contract.custom_parameters())
    {
        if (kvp.key() == "uri-bridge")
        {
            uri = kvp.value();
            contract_payload.set_uri(kvp.value());
            break;
        }
    }

    if (!events::check_solana_account(solana_address))
    {
        std::cout << "Invalid Solana address, send refund" << std::endl;
        std::vector<std::string> keys;
        std::vector<std::string> values;

        keys.push_back("zera_contract_id");
        keys.push_back("amount");
        keys.push_back("recipient");
        values.push_back(contract_id);
        values.push_back(amount);
        values.push_back(zera_address);
        events::release_native_zera_to_zera(keys, values, txn_hash);

        return;
    }

    std::string wrapped_mint = Hashing::derive_wrapped_mint(contract_id);
    db_mint_info::store_single(contract_id, wrapped_mint);
    
    contract_payload.set_uri(uri);

    size_t decimals_size = contract.coin_denomination().amount().size() - 1;
    std::string decimals = std::to_string(decimals_size);

    uint64_t amt = std::stoull(amount);
    contract_payload.set_amount(amt);
    contract_payload.set_zera_contract_id(contract_id);
    contract_payload.set_solana_wallet_address(solana_address);
    contract_payload.set_decimals(decimals);
    contract_payload.set_name(contract.name());
    contract_payload.set_symbol(contract.symbol());
    contract_payload.set_txn_hash(txn_hash);
    contract_payload.set_usd_amount(usd_amount);
    contract_payload.set_liquidity_usd(liquidity_usd);
    contract_payload.set_tier(tier);

    auto hash = Hashing::build_wrapped_zera_to_solana_hash(amt, solana_address, contract_id, contract.name(), contract.symbol(), decimals_size, uri, txn_hash, timestamp, usd_amount, liquidity_usd, tier);

    auto hash_hex = to_hex(hash);

    zera_guardian::SolanaPayload solana_payload;
    solana_payload.set_signed_hash(hash_hex);
    solana_payload.mutable_contract_payload()->CopyFrom(contract_payload);
    // solana_payload.mutable_timestamp()->set_seconds(timestamp);

    payload::process_solana_wrapped_payload(solana_payload, hash, txn_hash, timestamp, price_data);
}

void events::mint_native_zera_to_solana(const std::string contract_id, const std::string amount, const std::string solana_address, const std::string zera_address, const std::string txn_hash, const uint64_t timestamp)
{

    zera_guardian::SolanaMintPayload mint_payload;

    uint64_t amt = std::stoull(amount);
    mint_payload.set_amount(amt);
    mint_payload.set_zera_contract_id(contract_id);
    mint_payload.set_solana_wallet_address(solana_address);
    mint_payload.set_txn_hash(txn_hash);

    if (!events::check_solana_account(solana_address))
    {
        std::cout << "Invalid Solana address, send refund" << std::endl;
        std::vector<std::string> keys;
        std::vector<std::string> values;

        keys.push_back("zera_contract_id");
        keys.push_back("amount");
        keys.push_back("recipient");
        values.push_back(contract_id);
        values.push_back(amount);
        values.push_back(zera_address);
        events::release_native_zera_to_zera(keys, values, txn_hash);

        return;
    }

    uint64_t usd_amount = 0;
    uint64_t liquidity_usd = 0;
    std::string mint_id;

    GrpcClient::TokenPriceRequest(contract_id, usd_amount, liquidity_usd);

    if (usd_amount == 0 && contract_id != "$ZRA+0000")
    {
        std::cout << "Failed to get USD price for contract id: " << contract_id << ", send refund" << std::endl;
        std::vector<std::string> keys;
        std::vector<std::string> values;

        keys.push_back("zera_contract_id");
        keys.push_back("amount");
        keys.push_back("recipient");
        values.push_back(contract_id);
        values.push_back(amount);
        values.push_back(zera_address);
        events::release_native_zera_to_zera(keys, values, txn_hash);

        return;
    }

    // Hardcode usd amount for native zera tokens for now
    liquidity_usd = 10000000000000000;
    // Calculate tier based on liquidity
    uint8_t tier = 1;

    // Create PriceData for guardian consensus
    zera_guardian::PriceData price_data;
    price_data.set_usd_price(usd_amount);
    price_data.set_liquidity(liquidity_usd);
    // For Zera validator prices, we use current timestamp as block_id since there's no Jupiter block
    price_data.set_jupiter_block_id(timestamp);
    price_data.set_jupiter_timestamp(timestamp);

    mint_payload.set_liquidity_usd(liquidity_usd);
    mint_payload.set_tier(tier);
    mint_payload.set_usd_amount(usd_amount);

    auto hash = Hashing::build_wrapped_zera_to_solana_mint_hash(amt, solana_address, contract_id, txn_hash, timestamp, usd_amount, liquidity_usd, tier);

    auto hash_hex = to_hex(hash);

    zera_guardian::SolanaPayload solana_payload;
    solana_payload.set_signed_hash(hash_hex);
    solana_payload.mutable_mint_payload()->CopyFrom(mint_payload);

    payload::process_solana_wrapped_payload(solana_payload, hash, txn_hash, timestamp, price_data);
}

void events::release_native_solana_to_solana(const std::vector<std::string> &keys, const std::vector<std::string> &values, const std::string txn_hash, const uint64_t timestamp)
{

    std::string contract_id;
    std::string amount;
    std::string solana_address;
    std::string mint_id;
    std::string zera_address;
    double usd_price = 0.0;

    for (int i = 0; i < keys.size(); i++)
    {
        std::cout << keys[i] << ": " << values[i] << std::endl;
        if (keys[i] == "contract_id")
        {
            contract_id = values[i];
        }
        else if (keys[i] == "amount")
        {
            amount = values[i];
        }
        else if (keys[i] == "solana_address")
        {
            solana_address = values[i];
        }
        else if (keys[i] == "mint_id")
        {
            mint_id = values[i];
        }
        else if (keys[i] == "zera_address")
        {
            zera_address = values[i];
        }
    }

    std::string used_mint_id = mint_id;
    if (used_mint_id == SOL_MINT_ID)
    {
        mint_id = WRAPPED_SOL_MINT_ID;
    }
    zera_guardian::PriceData price_data;
    zera_guardian::SolanaReleasePayload release_payload;

    std::string price_data_string;
    if (!db_token_prices::get_single(PRICE_DATA_KEY + mint_id, price_data_string) || !price_data.ParseFromString(price_data_string))
    {
        price_data.set_usd_price(1000000000);
        price_data.set_liquidity(10000000 * USD_MULTIPLIER);
        price_data.set_jupiter_timestamp(0);
        release_payload.set_usd_amount(1000000000);
        release_payload.set_liquidity_usd(10000000 * USD_MULTIPLIER);
        release_payload.set_tier(1);
    }
    else
    {
        release_payload.set_usd_amount(price_data.usd_price());
        release_payload.set_liquidity_usd(price_data.liquidity());

        if (price_data.liquidity() < minimum_liquidity)
        {
            release_payload.set_tier(0);
        }
        else
        {
            release_payload.set_tier(1);
        }
    }

    if (contract_id.empty() || amount.empty() || solana_address.empty() || mint_id.empty() || !events::check_solana_account(solana_address))
    {
        std::cout << "Missing required fields or Invalid Solana address" << std::endl;

        std::vector<std::string> keys;
        std::vector<std::string> values;

        keys.push_back("zera_contract_id");
        keys.push_back("amount");
        keys.push_back("recipient");
        values.push_back(contract_id);
        values.push_back(amount);
        values.push_back(zera_address);
        events::mint_native_solana_to_zera(keys, values, txn_hash);
        return;
    }

    // std::string contract_data;
    // if(!db_contracts::get_single(contract_id, contract_data))
    // {
    //     return;
    // }

    uint64_t amt = std::stoull(amount);
    release_payload.set_zera_contract_id(contract_id);
    release_payload.set_amount(amt);
    release_payload.set_solana_wallet_address(solana_address);
    release_payload.set_solana_mint_address(mint_id);
    release_payload.set_txn_hash(txn_hash);

    // Check if this mint is a Token-2022 token
    bool is_2022 = false;
    std::string contract_data;
    if (db_contracts::get_single(used_mint_id, contract_data) && contract_data == "2022")
    {
        is_2022 = true;
    }
    else
    {
        const char *rpc_url = std::getenv("RPC_URL");
        if (!rpc_url || std::strlen(rpc_url) == 0)
            rpc_url = std::getenv("HTTP_URL");
        if (rpc_url && std::strlen(rpc_url) > 0)
        {
            is_2022 = check_is_token_2022(rpc_url, used_mint_id.c_str());
            if (is_2022)
            {
                db_contracts::store_single(used_mint_id, "2022");
            }
        }
    }
    if (is_2022)
    {
        std::cout << "Token-2022 release for mint: " << mint_id << std::endl;
    }

    std::vector<uint8_t> hash;

    hash = Hashing::build_release_spl_hash(amt, release_payload.solana_wallet_address(), txn_hash, mint_id, timestamp, price_data.usd_price(), price_data.liquidity(), release_payload.tier(), is_2022);
    
    auto hash_hex = to_hex(hash);

    std::cout << "Release hash hex: " << hash_hex << std::endl;
    zera_guardian::SolanaPayload solana_payload;
    solana_payload.set_signed_hash(hash_hex);
    solana_payload.mutable_release_payload()->CopyFrom(release_payload);
    // solana_payload.mutable_timestamp()->set_seconds(timestamp);

    payload::process_solana_payload(solana_payload, hash, txn_hash, timestamp);
}
