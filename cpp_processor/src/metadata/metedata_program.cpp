// g++ meta.cpp -lcurl -o meta
#include "metadata_program.h"

#include <curl/curl.h>
#include <string>
#include <vector>
#include <iostream>
#include <stdexcept>
#include <nlohmann/json.hpp>
#include <cstdint>
#include <cstring>
#include <optional>
#include <cassert>
#include <algorithm>
#include <iterator>
#include <sstream>
#include <iomanip>
#include <cmath>
#include <map>
#include "encoding.h"
#include "string_utils.h"
#include "hashing.h"
#include "db_base.h"
#include "guardian.pb.h"
#include "const.h"

using json = nlohmann::json;

namespace
{
    static size_t write_cb(void *ptr, size_t size, size_t nmemb, void *userdata)
    {
        std::string *out = reinterpret_cast<std::string *>(userdata);
        out->append(reinterpret_cast<char *>(ptr), size * nmemb);
        return size * nmemb;
    }

    // read little-endian u32
    uint32_t read_u32_le(const std::vector<uint8_t> &v, size_t &off)
    {
        if (off + 4 > v.size())
            throw std::runtime_error("truncated");
        uint32_t x = (uint32_t)v[off] | ((uint32_t)v[off + 1] << 8) | ((uint32_t)v[off + 2] << 16) | ((uint32_t)v[off + 3] << 24);
        off += 4;
        return x;
    }

    // read fixed 32 bytes
    std::array<uint8_t, 32> read_pubkey(const std::vector<uint8_t> &v, size_t &off)
    {
        if (off + 32 > v.size())
            throw std::runtime_error("truncated");
        std::array<uint8_t, 32> out{};
        std::memcpy(out.data(), v.data() + off, 32);
        off += 32;
        return out;
    }

    // read Borsh string
    std::string read_borsh_string(const std::vector<uint8_t> &v, size_t &off)
    {
        uint32_t len = read_u32_le(v, off);
        if (off + len > v.size())
            throw std::runtime_error("truncated");
        std::string s(reinterpret_cast<const char *>(v.data() + off), len);
        off += len;
        return s;
    }

    json rpc_post(const std::string &rpc_url, const json &req)
    {
        CURL *curl = curl_easy_init();
        if (!curl)
            throw std::runtime_error("curl init failed");
        std::string out;
        auto body = req.dump();

        curl_easy_setopt(curl, CURLOPT_URL, rpc_url.c_str());
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body.c_str());
        struct curl_slist *headers = nullptr;
        headers = curl_slist_append(headers, "Content-Type: application/json");
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &out);

        auto res = curl_easy_perform(curl);
        curl_slist_free_all(headers);
        curl_easy_cleanup(curl);
        if (res != CURLE_OK)
            throw std::runtime_error("curl error");

        return json::parse(out);
    }

    // Derive Metaplex metadata PDA: SHA256("metadata" + program_id + mint + bump + program_id + "ProgramDerivedAddress")
    std::pair<std::string, uint8_t> find_metadata_pda(const std::string &mint_base58, const std::string &metadata_program_id_base58)
    {
        std::vector<uint8_t> mint = base58_decode(mint_base58);
        std::vector<uint8_t> metadata_program_id = base58_decode(metadata_program_id_base58);
        
        if (mint.size() != 32 || metadata_program_id.size() != 32)
        {
            throw std::runtime_error("Invalid mint or program ID size");
        }

        const char* metadata_seed = "metadata";
        const char* pda_marker = "ProgramDerivedAddress";
        
        // Try bumps from 255 down to 0 to find valid off-curve PDA
        for (int bump = 255; bump >= 0; --bump)
        {
            std::vector<uint8_t> buffer;
            buffer.insert(buffer.end(), metadata_seed, metadata_seed + strlen(metadata_seed));
            buffer.insert(buffer.end(), metadata_program_id.begin(), metadata_program_id.end());
            buffer.insert(buffer.end(), mint.begin(), mint.end());
            buffer.push_back(static_cast<uint8_t>(bump));
            buffer.insert(buffer.end(), metadata_program_id.begin(), metadata_program_id.end());
            buffer.insert(buffer.end(), pda_marker, pda_marker + strlen(pda_marker));
            
            std::vector<uint8_t> hash = Hashing::sha2_256_hash(buffer);
            
            if (hash.size() == 32)
            {
                return {base58_encode(hash), static_cast<uint8_t>(bump)};
            }
        }
        
        throw std::runtime_error("Could not derive metadata PDA");
    }
}

int metadata::metadata_program(const std::string &mint_base58, MetadataProgram &metadata_program)
{
    // 1) Inputs
    std::string rpc = std::getenv("RPC_URL");                 // or your node/Helius
    
    //std::string mint_base58 = "So11111111111111111111111111111111111111112"; // example: wrapped SOL
    std::string TOKEN_METADATA_PROGRAM_ID = "metaqbxxUerdq28cj1RbAWkYQm3ybzjb6a8bt518x1s";

    // 2) Try Helius DAS API first (most efficient for Helius)
    std::string data_b64;
    
    
    json das_req = {
        {"jsonrpc", "2.0"},
        {"id", 1},
        {"method", "getAsset"},
        {"params", {mint_base58}}
    };
    
    json das_resp = rpc_post(rpc, das_req);
    
    // Check if DAS API returned valid data
    if (!das_resp.contains("error") && das_resp.contains("result") && das_resp["result"].contains("content"))
    {
        auto content = das_resp["result"]["content"];
        auto metadata_obj = content["metadata"];
        
        std::string das_name = sanitize_string(metadata_obj.value("name", ""));
        std::string das_symbol = sanitize_string(metadata_obj.value("symbol", ""));

        if (das_name.empty() || das_symbol.empty())
        {
            std::cout << "DAS returned empty name/symbol for " << mint_base58 << ", treating as failure\n";
        }
        else
        {
            metadata_program.name = das_name;
            metadata_program.symbol = das_symbol;

            if (content.contains("json_uri"))
            {
                metadata_program.uri = sanitize_string(content["json_uri"].get<std::string>());
            }

            if (das_resp["result"].contains("authorities"))
            {
                auto authorities = das_resp["result"]["authorities"];
                if (authorities.is_array() && !authorities.empty())
                {
                    metadata_program.update_authority = authorities[0].value("address", "");
                }
            }

            json mint_req = {
                {"jsonrpc", "2.0"},
                {"id", 2},
                {"method", "getAccountInfo"},
                {"params", {mint_base58, {{"encoding", "jsonParsed"}}}}
            };
            json mint_resp = rpc_post(rpc, mint_req);
            int decimals = mint_resp["result"]["value"]["data"]["parsed"]["info"]["decimals"].get<int>();
            metadata_program.decimals = std::string("1") + std::string(decimals, '0');

            return 0;
        }
    }
    
    // Fallback 2: Try Token-2022 metadata extension
    std::cout << "Trying Token-2022 metadata extension...\n";
    try
    {
        json ext_req = {
            {"jsonrpc", "2.0"},
            {"id", 2},
            {"method", "getAccountInfo"},
            {"params", {mint_base58, {{"encoding", "jsonParsed"}}}}
        };
        json ext_resp = rpc_post(rpc, ext_req);
        auto &info = ext_resp["result"]["value"]["data"]["parsed"]["info"];
        int decimals = info["decimals"].get<int>();

        if (info.contains("extensions") && info["extensions"].is_array())
        {
            for (auto &ext : info["extensions"])
            {
                if (ext.value("extension", "") == "tokenMetadata")
                {
                    auto &state = ext["state"];
                    std::string ext_name = sanitize_string(state.value("name", ""));
                    std::string ext_symbol = sanitize_string(state.value("symbol", ""));

                    if (!ext_name.empty() && !ext_symbol.empty())
                    {
                        std::cout << "✓ Found Token-2022 metadata: " << ext_symbol << " / " << ext_name << "\n";
                        metadata_program.name = ext_name;
                        metadata_program.symbol = ext_symbol;
                        metadata_program.uri = sanitize_string(state.value("uri", ""));
                        metadata_program.update_authority = state.value("updateAuthority", "");
                        metadata_program.decimals = std::string("1") + std::string(decimals, '0');
                        return 0;
                    }
                }
            }
        }
        std::cout << "No Token-2022 metadata extension found\n";
    }
    catch (const std::exception &e)
    {
        std::cout << "Token-2022 metadata check failed: " << e.what() << "\n";
    }

    // Fallback 3: Try Metaplex PDA derivation
    std::cout << "Trying PDA derivation...\n";
    
    try
    {
        // Try most common bump values (usually 254-255)
        std::vector<uint8_t> mint = base58_decode(mint_base58);
        std::vector<uint8_t> metadata_program_id = base58_decode(TOKEN_METADATA_PROGRAM_ID);
        const char* metadata_seed = "metadata";
        const char* pda_marker = "ProgramDerivedAddress";
        
        // Try most common bumps first
        std::vector<int> bumps_to_try = {255, 254, 253, 252, 251, 250};
        
        for (int bump : bumps_to_try)
        {
            std::vector<uint8_t> buffer;
            buffer.insert(buffer.end(), metadata_seed, metadata_seed + strlen(metadata_seed));
            buffer.insert(buffer.end(), metadata_program_id.begin(), metadata_program_id.end());
            buffer.insert(buffer.end(), mint.begin(), mint.end());
            buffer.push_back(static_cast<uint8_t>(bump));
            buffer.insert(buffer.end(), metadata_program_id.begin(), metadata_program_id.end());
            buffer.insert(buffer.end(), pda_marker, pda_marker + strlen(pda_marker));
            
            std::vector<uint8_t> hash = Hashing::sha2_256_hash(buffer);
            std::string metadata_pda = base58_encode(hash);
            
            std::cout << "Trying bump " << bump << "...\n";
            
            json pda_req = {
                {"jsonrpc", "2.0"},
                {"id", 3},
                {"method", "getAccountInfo"},
                {"params", {metadata_pda, {{"encoding", "base64"}}}}
            };
            
            json pda_resp = rpc_post(rpc, pda_req);
            
            if (!pda_resp["result"].is_null() && !pda_resp["result"]["value"].is_null())
            {
                std::cout << "✓ Found metadata at bump " << bump << "!\n";
                data_b64 = pda_resp["result"]["value"]["data"][0].get<std::string>();
                // Continue with normal parsing below
                goto parse_metadata;
            }
        }
        
        std::cerr << "No metadata account found for mint: " << mint_base58 << "\n";
        std::cerr << "Tried DAS API and PDA derivation.\n";
        return 1;
    }
    catch (const std::exception &e)
    {
        std::cerr << "Failed to query metadata: " << e.what() << "\n";
        return 1;
    }

parse_metadata:
    std::vector<uint8_t> raw;
    base64_decode(data_b64, raw);

    // 4) parse Borsh (just the early fields)
    size_t off = 0;
    uint8_t key = raw.at(off++); // Metadata key enum
    auto update_auth = read_pubkey(raw, off);
    auto mint_pk = read_pubkey(raw, off);
    std::string name = sanitize_string(read_borsh_string(raw, off));
    std::string symbol = sanitize_string(read_borsh_string(raw, off));
    std::string uri = sanitize_string(read_borsh_string(raw, off));

    // 5) decimals via getAccountInfo on the Mint (spl-token program)
    json mint_req = {
        {"jsonrpc", "2.0"},
        {"id", 2},
        {"method", "getAccountInfo"},
        {"params", {mint_base58, {{"encoding", "jsonParsed"}}}}};
    json mint_resp = rpc_post(rpc, mint_req);
    int decimals = mint_resp["result"]["value"]["data"]["parsed"]["info"]["decimals"].get<int>();


    std::vector<uint8_t> update_auth_vec(update_auth.begin(), update_auth.end());
    std::cout << "name:   " << name << "\n";
    std::cout << "symbol: " << symbol << "\n";
    std::cout << "uri:    " << uri << "\n";
    std::cout << "updateAuthority: " << base58_encode(update_auth_vec) + "[pubkey bytes]" << "\n";
    std::cout << "mint:   " << mint_base58 << "\n";
    std::cout << "decimals: " << decimals << "\n";

    metadata_program.name = name;
    metadata_program.symbol = symbol;
    metadata_program.uri = uri;
    metadata_program.update_authority = base58_encode(update_auth_vec);

    
    // Store the scale factor 10^decimals as a string (e.g., 6 -> "1000000")
    metadata_program.decimals = std::string("1") + std::string(decimals, '0');

    std::cout << "name size:   " << metadata_program.name.size() << "\n";
    std::cout << "symbol size: " << metadata_program.symbol.size() << "\n";
    std::cout << "uri size:    " << metadata_program.uri.size() << "\n";
    std::cout << "update_authority size: " << metadata_program.update_authority.size() << "\n";
    std::cout << "decimals size: " << metadata_program.decimals.size() << "\n";

    return 0;
}

// Cache TTL in seconds (10 minutes) - easy to change here
constexpr uint64_t PRICE_CACHE_TTL_SECONDS = 600;
constexpr uint64_t MAX_LIQUIDITY_USD = 10000000; // 10 million USD

// Get current Unix timestamp
static uint64_t get_current_timestamp()
{
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());
}

// Wrapper for backward compatibility - just returns price
bool metadata::get_usd_price_from_jupiter(const std::string &mint_id, zera_guardian::PriceData &price_data)
{
    try {
        return get_price_data(mint_id, price_data);
    } catch (const std::exception &e) {
        std::cerr << "Exception in get_usd_price_from_jupiter: " << e.what() << std::endl;
        return false;
    } catch (...) {
        std::cerr << "Unknown exception in get_usd_price_from_jupiter" << std::endl;
        return false;
    }
}

// Get full price data with caching - stores/retrieves from RocksDB
bool metadata::get_price_data(const std::string &mint_id, zera_guardian::PriceData &price_data)
{
    // Correct native SOL address if needed (system program vs wrapped SOL)
    std::string query_mint = mint_id;
    if (mint_id == "So11111111111111111111111111111111111111111")
    {
        query_mint = "So11111111111111111111111111111111111111112";
        std::cout << "Corrected native SOL address to wrapped SOL for Jupiter lookup\n";
    }

    // 1. Check RocksDB cache first (local Jupiter API cache, separate from consensus price)
    std::string cached_data;
    if (db_token_prices::get_single(mint_id, cached_data))
    {
        // Found in cache - parse and check expiry
        if (price_data.ParseFromString(cached_data))
        {
            uint64_t now = get_current_timestamp();
            if (price_data.expiry_time() > now)
            {
                // Cache is valid, return it
                std::cout << "Price cache hit for " << mint_id << " (expires in " 
                          << (price_data.expiry_time() - now) << "s)\n";
                return true;
            }
            std::cout << "Price cache expired for " << mint_id << ", fetching fresh data\n";
        }
    }

    // 2. Cache miss or expired - fetch from Jupiter
    // Always use the search API, but with the corrected mint address for native SOL
    std::string jupiter_url = "https://api.jup.ag/tokens/v2/search?query=" + query_mint;
    
    std::cout << "Querying Jupiter API for mint: " << query_mint << "\n";
    
    // Make HTTP GET request
    CURL *curl = curl_easy_init();
    if (!curl)
    {
        std::cerr << "Failed to initialize CURL\n";
        return false;
    }
    
    std::string response;
    struct curl_slist *headers = nullptr;
    headers = curl_slist_append(headers, "Accept: application/json");
    
    // Add Jupiter API key from environment variable (required after Dec 2025 migration)
    const char* jupiter_api_key = std::getenv("JUPITER_API_KEY");
    if (jupiter_api_key && std::strlen(jupiter_api_key) > 0)
    {
        std::string api_key_header = "x-api-key: " + std::string(jupiter_api_key);
        headers = curl_slist_append(headers, api_key_header.c_str());
    }
    else
    {
        std::cerr << "Warning: JUPITER_API_KEY environment variable not set. Jupiter API may reject requests.\n";
    }
    
    curl_easy_setopt(curl, CURLOPT_URL, jupiter_url.c_str());
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 10L);
    
    CURLcode res = curl_easy_perform(curl);
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    
    if (res != CURLE_OK)
    {
        std::cerr << "CURL request failed: " << curl_easy_strerror(res) << "\n";
        return false;
    }
    
    // Parse JSON response and populate PriceData
    try
    {
        json j = json::parse(response);
        
        json token_data;
        
        // Search API format: array of tokens
        if (!j.is_array() || j.empty())
        {
            std::cerr << "No tokens found for mint: " << query_mint << "\n";
            return false;
        }
        token_data = j[0];
        
        // Verify it's the correct mint (compare against query_mint, not mint_id, for native SOL)
        if (!token_data.contains("id") || token_data["id"].get<std::string>() != query_mint)
        {
            std::cerr << "Returned token ID doesn't match requested mint\n";
            return false;
        }
        
        // Extract and populate PriceData
        price_data.set_mint_address(mint_id);
        
        // Price can be in "usdPrice" (search API) or "price" (price API)
        double price_value = 0.0;
        if (token_data.contains("price") && !token_data["price"].is_null())
        {
            price_value = token_data["price"].get<double>();
        }
        else if (token_data.contains("usdPrice") && !token_data["usdPrice"].is_null())
        {
            price_value = token_data["usdPrice"].get<double>();
        }
        
        if (price_value > 0)
        {
            uint64_t usd_price_uint = static_cast<uint64_t>(price_value * USD_MULTIPLIER);
            if(usd_price_uint <= 0)
            {
                std::cerr << "Token value is less than 0.000000001 " << mint_id << "\n";
                price_data.set_usd_price(0);
                return false;
            }
            price_data.set_usd_price(usd_price_uint);
        }
        else
        {
            return false;
        }
        
        // Extract liquidity if available
        if (token_data.contains("liquidity") && !token_data["liquidity"].is_null())
        {
            uint64_t raw_liquidity = static_cast<uint64_t>(token_data["liquidity"].get<double>());

            if(raw_liquidity > MAX_LIQUIDITY_USD)
            {
                raw_liquidity = MAX_LIQUIDITY_USD;
            }
            
            uint64_t liquidity_uint = static_cast<uint64_t>(raw_liquidity * USD_MULTIPLIER);
            price_data.set_liquidity(liquidity_uint);
        }
        else
        {
            return false;
        }
        
        // Extract blockId from Jupiter (field is "priceBlockId")
        if (token_data.contains("priceBlockId") && !token_data["priceBlockId"].is_null())
        {
            price_data.set_jupiter_block_id(token_data["priceBlockId"].get<uint64_t>());
        }
        else
        {
            return false;
        }
        
        // Extract updatedAt timestamp - convert ISO 8601 string to Unix timestamp
        if (token_data.contains("updatedAt") && !token_data["updatedAt"].is_null())
        {
            std::string iso_timestamp = token_data["updatedAt"].get<std::string>();
            // Parse ISO 8601: "2025-12-05T23:59:45.181225024Z"
            std::tm tm = {};
            std::istringstream ss(iso_timestamp);
            ss >> std::get_time(&tm, "%Y-%m-%dT%H:%M:%S");
            if (!ss.fail())
            {
                std::time_t epoch_time = timegm(&tm);
                price_data.set_jupiter_timestamp(static_cast<uint64_t>(epoch_time));
            }
            else
            {
                std::cerr << "Failed to parse Jupiter timestamp: " << iso_timestamp << "\n";
                return false;
            }
        }
        else
        {
            return false;
        }
        
        // Set expiry time (current time + TTL)
        uint64_t expiry = price_data.jupiter_timestamp() + PRICE_CACHE_TTL_SECONDS;
        price_data.set_expiry_time(expiry);
        
        // 3. Store in local Jupiter API cache (NOT the consensus price key)
        std::string serialized;
        price_data.SerializeToString(&serialized);
        db_token_prices::store_single(mint_id, serialized);
        
        std::cout << "Jupiter Price (" << token_data.value("symbol", "?") << "): $" 
                  << std::fixed << std::setprecision(8) << (price_data.usd_price() / static_cast<double>(USD_MULTIPLIER))
                  << " (cached until " << expiry << ")\n";
    }
    catch (const std::exception &e)
    {
        std::cerr << "Failed to parse Jupiter response: " << e.what() << "\n";
        return false;
    }

    return true;
}
