#include "guardians_client.h"
#include "db_base.h"
#include "google/protobuf/timestamp.pb.h"
#include <google/protobuf/util/time_util.h>
#include <grpcpp/grpcpp.h>
#include "const.h"
#include "signatures.h"
#include "guardian_config.h"
#include "encoding.h"
#include "payload.h"
#include "hashing.h"
#include "payload_mutex.h"
#include <algorithm>
#include <thread>
#include <map>

namespace
{
    void process_response(const zera_guardian::GuardianPayloadResponse& response)
    {
        // Acquire SHARED payload-specific mutex (same mutex used by guardians_service.cpp)
        auto pmutex = payload_mutex::get_payload_mutex(response.txn_hash());
        std::lock_guard<std::mutex> lock(*pmutex);
        
        // Load the main GuardianPayload (with repeated guardians field)
        std::string guardian_payload_string;
        zera_guardian::GuardianPayload guardian_payload;
        if(!db_guardians_payloads::get_single(response.txn_hash(), guardian_payload_string) || 
           !guardian_payload.ParseFromString(guardian_payload_string))
        {
            std::cerr << "Failed to load guardian payload for process_response: " << response.txn_hash() << std::endl;
            return;
        }

        // Verify the guardian is registered
        std::string guardian_auth_string;
        zera_guardian::GuardianAuth guardian_auth;
        if(!db_guardians::get_single(response.zera_key(), guardian_auth_string) || 
           !guardian_auth.ParseFromString(guardian_auth_string))
        {
            std::cerr << "Guardian not registered: " << response.zera_key() << std::endl;
            return;
        }

        // Verify keys match
        if(guardian_auth.zera_key() != response.zera_key() || guardian_auth.solana_key() != response.solana_key())
        {
            std::cerr << "Guardian keys mismatch for: " << response.zera_key() << std::endl;
            return;
        }

        // Verify signature based on payload type
        if(guardian_payload.has_solana_payload())
        {
            if(!signatures::verify_hash(response.payload_hash(), response.signature(), response.solana_key(), false))
            {
                std::cerr << "Invalid Solana signature from guardian: " << response.zera_key() << std::endl;
                return;
            }
        }
        else if(guardian_payload.has_zera_payload())
        {
            if(!signatures::verify_hash(response.payload_hash(), response.signature(), response.zera_key(), true))
            {
                std::cerr << "Invalid Zera signature from guardian: " << response.zera_key() << std::endl;
                return;
            }
        }
        else
        {
            std::cerr << "Guardian payload has no valid payload type" << std::endl;
            return;
        }

        // Check if this guardian already confirmed
        bool already_confirmed = false;
        for(auto& guardian : guardian_payload.guardians()){
            if(guardian.zera_key() == response.zera_key())
            {
                already_confirmed = true;
                break;
            }
        }

        // If not already confirmed, add their confirmation to our list
        if(!already_confirmed){
            zera_guardian::GuardianPayloadResponse* new_guardian = guardian_payload.add_guardians();
            new_guardian->CopyFrom(response);
            
            // Save updated payload
            db_guardians_payloads::store_single(response.txn_hash(), guardian_payload.SerializeAsString());
            
            std::cout << "Added verified confirmation from guardian: " << response.zera_key() << std::endl;
        }

        // Check if we've reached threshold (still inside mutex)
        if(guardian_payload.guardians().size() >= GuardianConfig::get_threshold()){
            // Deduplicate guardians by zera_key before building final payload
            std::map<std::string, zera_guardian::GuardianPayloadResponse> unique_guardians;
            for(auto& guardian : guardian_payload.guardians()){
                if(unique_guardians.find(guardian.zera_key()) == unique_guardians.end()){
                    unique_guardians[guardian.zera_key()] = guardian;
                }
            }

            std::vector<zera_guardian::GuardianPayloadResponse> guardian_responses;
            int threshold = GuardianConfig::get_threshold();
            for(auto& [key, guardian] : unique_guardians){
                guardian_responses.push_back(guardian);
            }
            
            // Sort guardian keys alphabetically by zera_key
            std::sort(guardian_responses.begin(), guardian_responses.end(), 
                [](const zera_guardian::GuardianPayloadResponse& a, const zera_guardian::GuardianPayloadResponse& b){
                    return a.zera_key() < b.zera_key();
                });

            // Create final payload based on type
            if(guardian_payload.has_solana_payload()){
                zera_guardian::SolanaPayload solana_payload;
                solana_payload.CopyFrom(guardian_payload.solana_payload());
                solana_payload.set_signed_hash(response.payload_hash());
                // Timestamp already correct from CopyFrom (consensus timestamp for register flows)
                solana_payload.clear_signatures();
                solana_payload.clear_public_keys();
                int x = 0;
                for(auto& guardian : guardian_responses){
                    solana_payload.add_signatures(guardian.signature());
                    solana_payload.add_public_keys(guardian.solana_key());
                    x++;
                    if(x >= threshold){ break; }
                }
                payload::store_payload(response.txn_hash(), solana_payload);
            }
            else if(guardian_payload.has_zera_payload()){
                zera_guardian::ZeraPayload zera_payload;
                zera_payload.CopyFrom(guardian_payload.zera_payload());
                zera_payload.set_signed_hash(response.payload_hash());
                zera_payload.clear_signatures();
                zera_payload.clear_public_keys();
                int x = 0;
                for(auto& guardian : guardian_responses){
                    zera_payload.add_signatures(guardian.signature());
                    zera_payload.add_public_keys(guardian.zera_key());
                    x++;
                    if(x >= threshold){ break; }
                }
                payload::store_payload(response.txn_hash(), zera_payload);
            }
        }
    }  // mutex released here
}
void GuardiansClient::AuthenticateGuardian(const zera_guardian::GuardianPayloadResponse& my_response)
{

    // Load the guardian payload to determine if it's Solana or Zera
    std::string guardian_payload_string;
    zera_guardian::GuardianPayload guardian_payload;

    if(!db_guardians_payloads::get_single(my_response.txn_hash(), guardian_payload_string) || 
       !guardian_payload.ParseFromString(guardian_payload_string))
    {
        std::cerr << "Failed to load guardian payload for AuthenticateGuardian: " << my_response.txn_hash() << std::endl;
        return;
    }


    // Convert GuardianPayloadResponse to GuardianPayloadRequest
    zera_guardian::GuardianPayloadRequest request;
    request.set_zera_key(my_response.zera_key());
    request.set_solana_key(my_response.solana_key());
    request.set_payload_hash(my_response.payload_hash());
    request.set_signature(my_response.signature());
    request.set_is_solana(guardian_payload.has_solana_payload());
    request.set_txn_hash(my_response.txn_hash());

    std::cout << "payload hash: " << my_response.payload_hash() << std::endl;

    // Get all guardians to contact
    std::string all_guardian_auth_string;
    zera_guardian::AllGuardianAuth all_guardian_auth;
    if(!db_guardians::get_single(ALL_GUARDIAN_AUTH_KEY, all_guardian_auth_string) ||
       !all_guardian_auth.ParseFromString(all_guardian_auth_string))
    {
        std::cerr << "Failed to load guardian list" << std::endl;
        return;
    }

    std::vector<zera_guardian::GuardianAuth> retry_guardians;

    // Contact each guardian
    for(auto& guardian : all_guardian_auth.guardians())
    {
        // Skip ourselves
        if(guardian.zera_key() == request.zera_key())
        {
            continue;
        }

        grpc::ClientContext context;
        context.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(5));
        zera_guardian::GuardianPayloadResponse response;
        
        std::shared_ptr<grpc::Channel> channel = grpc::CreateChannel(
            guardian.host() + ":" + guardian.port(), 
            grpc::InsecureChannelCredentials()
        );
        std::unique_ptr<zera_guardian::GuardianService::Stub> stub(
            zera_guardian::GuardianService::NewStub(channel)
        );
        
        grpc::Status status = stub->AuthenticateGuardian(&context, request, &response);
        if(status.ok())
        {
            std::cout << "Received confirmation from guardian: " << response.zera_key() << std::endl;
            process_response(response);
        }
        else
        {
            std::cout << "host: " << guardian.host() << ":" << guardian.port() << std::endl;
            std::cout << "Failed to contact guardian " << guardian.zera_key() 
                      << " at " << guardian.host() << ":" << guardian.port()
                      << " - Code: " << status.error_code()
                      << " - Message: '" << status.error_message() << "'"
                      << " - Details: '" << status.error_details() << "'" << std::endl;
            retry_guardians.push_back(guardian);
        }
    }

    // Retry failed guardians with exponential backoff
    if(!retry_guardians.empty())
    {
        // First check if threshold already reached before starting retries
        std::string check_payload_string;
        zera_guardian::GuardianPayload check_payload;
        if(db_guardians_payloads::get_single(my_response.txn_hash(), check_payload_string) && 
           check_payload.ParseFromString(check_payload_string) &&
           check_payload.guardians().size() >= GuardianConfig::get_threshold())
        {
            std::cout << "Threshold already reached (" << check_payload.guardians().size() << "/" 
                      << GuardianConfig::get_threshold() << "), skipping retries entirely" << std::endl;
            return;
        }
        
        std::cout << "Retrying " << retry_guardians.size() << " failed guardians..." << std::endl;
        
        for(int retry_attempt = 0; retry_attempt < 3; retry_attempt++)
        {
            if(retry_guardians.empty()) break;
            
            // Exponential backoff: 200ms, 400ms, 800ms
            std::this_thread::sleep_for(std::chrono::milliseconds(200 * (1 << retry_attempt)));
            
            // Reload the payload to check if guardians confirmed via reverse path
            std::string updated_payload_string;
            zera_guardian::GuardianPayload updated_payload;
            if(db_guardians_payloads::get_single(my_response.txn_hash(), updated_payload_string) && 
               updated_payload.ParseFromString(updated_payload_string))
            {
                // Check if we've already reached threshold - no need to continue retrying
                if(updated_payload.guardians().size() >= GuardianConfig::get_threshold())
                {
                    std::cout << "Threshold reached (" << updated_payload.guardians().size() << "/" 
                              << GuardianConfig::get_threshold() << "), stopping retries" << std::endl;
                    break;
                }
                
                std::vector<zera_guardian::GuardianAuth> still_failing;
                
                for(auto& guardian : retry_guardians)
                {
                    // Check if this guardian already confirmed (they called us instead)
                    bool already_confirmed = false;
                    for(auto& confirmed_guardian : updated_payload.guardians())
                    {
                        if(confirmed_guardian.zera_key() == guardian.zera_key() && 
                           confirmed_guardian.solana_key() == guardian.solana_key())
                        {
                            already_confirmed = true;
                            std::cout << "Guardian " << guardian.zera_key() << " already confirmed via reverse path, skipping retry" << std::endl;
                            break;
                        }
                    }
                    
                    // Skip retry if already confirmed
                    if(already_confirmed) continue;
                    
                    // Try to contact guardian again
                    grpc::ClientContext context;
                    context.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(5));
                    zera_guardian::GuardianPayloadResponse response;
                    
                    std::shared_ptr<grpc::Channel> channel = grpc::CreateChannel(
                        guardian.host() + ":" + guardian.port(), 
                        grpc::InsecureChannelCredentials()
                    );
                    std::unique_ptr<zera_guardian::GuardianService::Stub> stub(
                        zera_guardian::GuardianService::NewStub(channel)
                    );
                    
                    grpc::Status status = stub->AuthenticateGuardian(&context, request, &response);
                    if(status.ok())
                    {
                        std::cout << "Retry successful for guardian: " << response.zera_key() << std::endl;
                        process_response(response);
                    }
                    else
                    {
                        still_failing.push_back(guardian);
                    }
                }
                
                retry_guardians = still_failing;
            }
            else
            {
                std::cerr << "Failed to reload guardian payload during retry" << std::endl;
                break;
            }
        }
        
        if(!retry_guardians.empty())
        {
            std::cerr << "Permanently failed to contact " << retry_guardians.size() << " guardians after retries" << std::endl;
        }
    }
}

void GuardiansClient::AuthenticateGuardianWithPrice(const zera_guardian::GuardianPayloadResponse& my_response, const zera_guardian::PriceData& price_data)
{
    // Load the guardian payload
    std::string guardian_payload_string;
    zera_guardian::GuardianPayload guardian_payload;

    if(!db_guardians_payloads::get_single(my_response.txn_hash(), guardian_payload_string) || 
       !guardian_payload.ParseFromString(guardian_payload_string))
    {
        std::cerr << "Failed to load guardian payload for AuthenticateGuardianWithPrice: " << my_response.txn_hash() << std::endl;
        return;
    }

    // Get all guardians to contact
    std::string all_guardian_auth_string;
    zera_guardian::AllGuardianAuth all_guardian_auth;
    if(!db_guardians::get_single(ALL_GUARDIAN_AUTH_KEY, all_guardian_auth_string) ||
       !all_guardian_auth.ParseFromString(all_guardian_auth_string))
    {
        std::cerr << "Failed to load guardian list" << std::endl;
        return;
    }

    std::cout << "🔄 Starting TWO-PHASE PRICE CONSENSUS for txn: " << my_response.txn_hash() << std::endl;
    std::cout << "📊 Our price data - block_id: " << price_data.jupiter_block_id() 
              << ", price: " << price_data.usd_price() 
              << ", liquidity: " << price_data.liquidity() << std::endl;

    // ========================================
    // PHASE 1: Collect all price data (NO SIGNING)
    // ========================================
    std::cout << "📊 PHASE 1: Collecting price data from all guardians..." << std::endl;
    
    // Track the consensus price - start with our own price
    zera_guardian::PriceData consensus_price;
    consensus_price.CopyFrom(price_data);
    
    std::vector<zera_guardian::GuardianAuth> reachable_guardians;
    
    for(auto& guardian : all_guardian_auth.guardians())
    {
        // Skip ourselves
        if(guardian.zera_key() == my_response.zera_key())
        {
            continue;
        }

        grpc::ClientContext context;
        context.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(5));
        zera_guardian::PriceDataRequest price_request;
        zera_guardian::PriceDataResponse price_response;
        
        price_request.set_mint_address(guardian_payload.solana_payload().register_payload().solana_mint_id());
        price_request.set_txn_hash(my_response.txn_hash());
        
        std::shared_ptr<grpc::Channel> channel = grpc::CreateChannel(
            guardian.host() + ":" + guardian.port(), 
            grpc::InsecureChannelCredentials()
        );
        std::unique_ptr<zera_guardian::GuardianService::Stub> stub(
            zera_guardian::GuardianService::NewStub(channel)
        );
        
        grpc::Status status = stub->GetPriceData(&context, price_request, &price_response);
        if(status.ok())
        {
            reachable_guardians.push_back(guardian);
            
            if(price_response.has_price() && price_response.has_price_data())
            {
                const auto& resp_price = price_response.price_data();
                // Select price with lowest jupiter_block_id (earliest observation)
                // If block_ids are equal, use lowest timestamp as tiebreaker
                if(resp_price.jupiter_block_id() < consensus_price.jupiter_block_id() ||
                   (resp_price.jupiter_block_id() == consensus_price.jupiter_block_id() && 
                    resp_price.jupiter_timestamp() < consensus_price.jupiter_timestamp()))
                {
                    std::cout << "📊 Found earlier price from " << price_response.zera_key() 
                              << " (block_id: " << resp_price.jupiter_block_id() << " vs " 
                              << consensus_price.jupiter_block_id() << ")" << std::endl;
                    consensus_price.CopyFrom(resp_price);
                }
            }
            else
            {
                std::cout << "📊 Guardian " << guardian.zera_key() << " has no cached price yet" << std::endl;
            }
        }
        else
        {
            std::cout << "⚠️ Failed to get price from guardian " << guardian.zera_key() 
                      << " - Code: " << status.error_code() << std::endl;
        }
    }

    std::cout << "📊 PHASE 1 COMPLETE: Consensus price block_id=" << consensus_price.jupiter_block_id() 
              << ", price=" << consensus_price.usd_price() << std::endl;
    std::cout << "📊 Reachable guardians: " << reachable_guardians.size() << std::endl;

    // ========================================
    // PHASE 2: Sign consensus price and collect signatures
    // ========================================
    std::cout << "✍️ PHASE 2: Signing consensus price and collecting signatures..." << std::endl;
    
    // Build the hash with consensus price
    auto register_payload = guardian_payload.solana_payload().register_payload();
    
    // Determine tier based on consensus liquidity
    int32_t tier = 1;
    if(consensus_price.liquidity() < minimum_liquidity)
    {
        tier = 0;
    }
    
    // tx_signature is already in hex format (converted in solana_events.cpp)
    auto tx_signature_hex = register_payload.tx_signature();
    
    auto consensus_hash = Hashing::build_register_token_hash(
        register_payload.solana_mint_id(),
        consensus_price.usd_price(),
        consensus_price.liquidity(),
        tier,
        tx_signature_hex,
        consensus_price.jupiter_timestamp()
    );
    
    if(consensus_hash.empty())
    {
        std::cerr << "❌ Failed to build consensus hash" << std::endl;
        return;
    }
    
    auto consensus_hash_hex = to_hex(consensus_hash);
    
    // Sign the consensus hash
    auto my_signature = signatures::sign_hash(consensus_hash, GuardianConfig::get_key_pair());
    std::string my_signature_b58 = base58_encode(my_signature);
    
    std::cout << "✍️ Consensus hash: " << consensus_hash_hex << std::endl;
    
    // Update our stored payload with consensus price
    zera_guardian::SolanaPayload updated_solana_payload;
    updated_solana_payload.CopyFrom(guardian_payload.solana_payload());
    updated_solana_payload.mutable_register_payload()->set_price_usd(consensus_price.usd_price());
    updated_solana_payload.mutable_register_payload()->set_liquidity_usd(consensus_price.liquidity());
    updated_solana_payload.mutable_register_payload()->set_tier(tier);
    updated_solana_payload.set_signed_hash(consensus_hash_hex);
    updated_solana_payload.mutable_timestamp()->set_seconds(consensus_price.jupiter_timestamp());
    
    // Create our response with consensus data
    zera_guardian::GuardianPayloadResponse my_consensus_response;
    my_consensus_response.set_zera_key(GuardianConfig::get_public_key_b58());
    my_consensus_response.set_solana_key(GuardianConfig::get_solana_public_key_b58());
    my_consensus_response.set_payload_hash(consensus_hash_hex);
    my_consensus_response.set_signature(my_signature_b58);
    my_consensus_response.set_txn_hash(my_response.txn_hash());
    my_consensus_response.mutable_price_data()->CopyFrom(consensus_price);
    
    // Update guardian payload under shared mutex to prevent races with service handler
    {
        auto pmutex = payload_mutex::get_payload_mutex(my_response.txn_hash());
        std::lock_guard<std::mutex> lock(*pmutex);
        
        // Reload payload from DB to get latest state (service may have modified it)
        std::string fresh_payload_string;
        zera_guardian::GuardianPayload fresh_payload;
        if(db_guardians_payloads::get_single(my_response.txn_hash(), fresh_payload_string) &&
           fresh_payload.ParseFromString(fresh_payload_string))
        {
            guardian_payload.CopyFrom(fresh_payload);
        }
        
        // Update with consensus data
        guardian_payload.mutable_solana_payload()->CopyFrom(updated_solana_payload);
        guardian_payload.set_payload_hash(consensus_hash_hex);
        guardian_payload.mutable_timestamp()->set_seconds(consensus_price.jupiter_timestamp());
        guardian_payload.clear_guardians();
        
        // Add our own signature
        guardian_payload.add_guardians()->CopyFrom(my_consensus_response);
        
        // Save updated payload and price
        db_guardians_payloads::store_single(my_response.txn_hash(), guardian_payload.SerializeAsString());
        db_guardians_payloads::store_single(my_response.txn_hash() + "_OWN", my_consensus_response.SerializeAsString());
        db_guardians_payloads::store_single(my_response.txn_hash() + "_PRICE", consensus_price.SerializeAsString());

        // Store consensus price in token prices DB so that subsequent wrap/mint flows
        // all read the same agreed-upon price (instead of each guardian's own Jupiter lookup)
        std::string consensus_mint_id = guardian_payload.solana_payload().register_payload().solana_mint_id();
        db_token_prices::store_single(PRICE_DATA_KEY + consensus_mint_id, consensus_price.SerializeAsString());
        std::cout << "📊 Stored consensus price in token_prices DB for mint: " << consensus_mint_id 
                  << " (price: " << consensus_price.usd_price() << ", block_id: " << consensus_price.jupiter_block_id() << ")" << std::endl;
    }
    
    // Now request signatures from all reachable guardians
    zera_guardian::GuardianPayloadRequest sign_request;
    sign_request.set_zera_key(my_consensus_response.zera_key());
    sign_request.set_solana_key(my_consensus_response.solana_key());
    sign_request.set_payload_hash(consensus_hash_hex);
    sign_request.set_signature(my_signature_b58);
    sign_request.set_is_solana(true);
    sign_request.set_txn_hash(my_response.txn_hash());
    sign_request.mutable_price_data()->CopyFrom(consensus_price);
    
    for(auto& guardian : reachable_guardians)
    {
        grpc::ClientContext context;
        context.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(5));
        zera_guardian::GuardianPayloadResponse response;
        
        std::shared_ptr<grpc::Channel> channel = grpc::CreateChannel(
            guardian.host() + ":" + guardian.port(), 
            grpc::InsecureChannelCredentials()
        );
        std::unique_ptr<zera_guardian::GuardianService::Stub> stub(
            zera_guardian::GuardianService::NewStub(channel)
        );
        
        grpc::Status status = stub->AuthenticateGuardian(&context, sign_request, &response);
        if(status.ok())
        {
            std::cout << "✍️ Received signature from guardian: " << response.zera_key() << std::endl;
            
            // Only process if they signed the same hash (consensus price)
            if(response.payload_hash() == consensus_hash_hex)
            {
                process_response(response);
            }
            else
            {
                std::cout << "⚠️ Guardian " << response.zera_key() << " signed different hash, ignoring" << std::endl;
            }
        }
        else
        {
            std::cout << "⚠️ Failed to get signature from guardian " << guardian.zera_key() 
                      << " - " << status.error_message() << std::endl;
        }
    }

    // Check if we've reached threshold
    std::string final_payload_string;
    zera_guardian::GuardianPayload final_payload;
    if(db_guardians_payloads::get_single(my_response.txn_hash(), final_payload_string) && 
       final_payload.ParseFromString(final_payload_string))
    {
        if(final_payload.guardians().size() >= GuardianConfig::get_threshold())
        {
            std::cout << "✅ PHASE 2 COMPLETE: " << final_payload.guardians().size() << "/" 
                      << GuardianConfig::get_threshold() << " signatures collected - threshold reached!" << std::endl;
        }
        else
        {
            std::cout << "⚠️ PHASE 2 FINISHED: " << final_payload.guardians().size() << "/" 
                      << GuardianConfig::get_threshold() << " signatures collected - threshold NOT reached" << std::endl;
        }
    }
}
