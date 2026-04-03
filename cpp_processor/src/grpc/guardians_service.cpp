#include "grpc_service.h"
#include "db_base.h"
#include "signatures.h"
#include <algorithm>
#include <map>
#include "guardian_config.h"
#include "payload.h"
#include "payload_mutex.h"
#include "hashing.h"
#include "encoding.h"
#include "const.h"

grpc::Status GuardianImpl::AuthenticateGuardian(grpc::ServerContext *context, const zera_guardian::GuardianPayloadRequest *request, zera_guardian::GuardianPayloadResponse *response)
{
    try {
        std::cout << "🔐 AuthenticateGuardian called from: " << request->zera_key() << " for payload: " << request->payload_hash() << std::endl;
        
        std::string guardian_auth_string;
        zera_guardian::GuardianAuth guardian_auth;
        //Does guardian exist?
        if(!db_guardians::get_single(request->zera_key(), guardian_auth_string) || !guardian_auth.ParseFromString(guardian_auth_string))
        {
            return grpc::Status(grpc::StatusCode::NOT_FOUND, "Guardian not found");
        }

        if(guardian_auth.zera_key() != request->zera_key() || guardian_auth.solana_key() != request->solana_key()){
            return grpc::Status(grpc::StatusCode::INVALID_ARGUMENT, "Guardian not found");
        }

        std::string guardian_payload_string;
        zera_guardian::GuardianPayload guardian_payload;
        //Does payload exist?
        if(!db_guardians_payloads::get_single(request->txn_hash(), guardian_payload_string) || !guardian_payload.ParseFromString(guardian_payload_string))
        {
            std::cout << "❌ Guardian payload not found: AuthenticateGuardian 1" << request->txn_hash() << std::endl;
            return grpc::Status(grpc::StatusCode::NOT_FOUND, "Guardian payload not found");
        }
        std::string guardian_payload_own_string;
    zera_guardian::GuardianPayloadResponse guardian_payload_own;
    //Have I made my own copy of the payload?
    if(!db_guardians_payloads::get_single(request->txn_hash() + "_OWN", guardian_payload_own_string) || !guardian_payload_own.ParseFromString(guardian_payload_own_string))
    {
        std::cout << "Guardian payload own not found: " << request->payload_hash() + "_OWN" << std::endl;
        return grpc::Status(grpc::StatusCode::NOT_FOUND, "Guardian payload own not found");
    }

    //Is the payload a solana payload?
    //verify hash and signature
    if(request->is_solana()){
        if(!signatures::verify_hash(request->payload_hash(), request->signature(), request->solana_key(), false))
        {
            return grpc::Status(grpc::StatusCode::INVALID_ARGUMENT, "Invalid signature");
        }
        if(!guardian_payload.has_solana_payload() || guardian_payload.has_zera_payload()){
            return grpc::Status(grpc::StatusCode::INVALID_ARGUMENT, "Guardian payload is not a solana payload");
        }
    }
    else{
        if(!signatures::verify_hash(request->payload_hash(), request->signature(), request->zera_key(), true))
        {
            return grpc::Status(grpc::StatusCode::INVALID_ARGUMENT, "Invalid signature");
        }
        if(!guardian_payload.has_zera_payload() || guardian_payload.has_solana_payload()){
            return grpc::Status(grpc::StatusCode::INVALID_ARGUMENT, "Guardian payload is not a zera payload");
        }
    }

    //Copy my own payload to the response
    response->CopyFrom(guardian_payload_own);

    // If request has consensus price data AND this is a register payload,
    // adopt the consensus price, recompute hash, re-sign, and return updated response
    if(request->has_price_data() && guardian_payload.has_solana_payload() && 
       guardian_payload.solana_payload().has_register_payload())
    {
        const auto& consensus_price = request->price_data();
        auto register_payload = guardian_payload.solana_payload().register_payload();
        
        // Determine tier based on consensus liquidity
        int32_t tier = 1;
        if(consensus_price.liquidity() < minimum_liquidity)
        {
            tier = 0;
        }

        // Recompute hash with consensus price
        auto consensus_hash = Hashing::build_register_token_hash(
            register_payload.solana_mint_id(),
            consensus_price.usd_price(),
            consensus_price.liquidity(),
            tier,
            register_payload.tx_signature(),
            consensus_price.jupiter_timestamp()
        );
        auto consensus_hash_hex = to_hex(consensus_hash);

        // Re-sign with our key
        auto my_signature = signatures::sign_hash(consensus_hash, GuardianConfig::get_key_pair());
        std::string my_signature_b58 = base58_encode(my_signature);

        std::cout << "📊 Adopted consensus price (block_id: " << consensus_price.jupiter_block_id()
                  << ", price: " << consensus_price.usd_price() << ") - re-signed hash: " << consensus_hash_hex << std::endl;

        // Update our stored payload with consensus data
        zera_guardian::SolanaPayload updated_solana_payload;
        updated_solana_payload.CopyFrom(guardian_payload.solana_payload());
        updated_solana_payload.mutable_register_payload()->set_price_usd(consensus_price.usd_price());
        updated_solana_payload.mutable_register_payload()->set_liquidity_usd(consensus_price.liquidity());
        updated_solana_payload.mutable_register_payload()->set_tier(tier);
        updated_solana_payload.set_signed_hash(consensus_hash_hex);
        updated_solana_payload.mutable_timestamp()->set_seconds(consensus_price.jupiter_timestamp());
        updated_solana_payload.clear_signatures();
        updated_solana_payload.add_signatures(my_signature_b58);
        updated_solana_payload.clear_public_keys();
        updated_solana_payload.add_public_keys(GuardianConfig::get_solana_public_key_b58());

        // Update our own response
        guardian_payload_own.set_payload_hash(consensus_hash_hex);
        guardian_payload_own.set_signature(my_signature_b58);
        guardian_payload_own.mutable_price_data()->CopyFrom(consensus_price);

        // Update stored payload
        guardian_payload.mutable_solana_payload()->CopyFrom(updated_solana_payload);
        guardian_payload.set_payload_hash(consensus_hash_hex);
        guardian_payload.mutable_timestamp()->set_seconds(consensus_price.jupiter_timestamp());
        guardian_payload.clear_guardians();
        guardian_payload.add_guardians()->CopyFrom(guardian_payload_own);

        db_guardians_payloads::store_single(request->txn_hash(), guardian_payload.SerializeAsString());
        db_guardians_payloads::store_single(request->txn_hash() + "_OWN", guardian_payload_own.SerializeAsString());
        db_guardians_payloads::store_single(request->txn_hash() + "_PRICE", consensus_price.SerializeAsString());
        
        // Store consensus price in token prices DB for wrap/mint flows
        db_token_prices::store_single(PRICE_DATA_KEY + register_payload.solana_mint_id(), consensus_price.SerializeAsString());

        // Return our updated response
        response->CopyFrom(guardian_payload_own);
    }
    else
    {
        // No consensus price - just include stored price data if available
        std::string stored_price_string;
        zera_guardian::PriceData stored_price;
        if(db_guardians_payloads::get_single(request->txn_hash() + "_PRICE", stored_price_string) &&
           stored_price.ParseFromString(stored_price_string))
        {
            response->mutable_price_data()->CopyFrom(stored_price);
        }
    }

    if(db_payloads::exist(request->payload_hash())){
        return grpc::Status::OK;
    }

    // Acquire SHARED payload-specific mutex (same mutex used by guardians_client.cpp)
    {
        auto pmutex = payload_mutex::get_payload_mutex(request->txn_hash());
        std::lock_guard<std::mutex> lock(*pmutex);
        // Reload payload inside the lock to get latest state
        if(!db_guardians_payloads::get_single(request->txn_hash(), guardian_payload_string) || 
           !guardian_payload.ParseFromString(guardian_payload_string))
        {
            std::cout << "❌ Guardian payload not found: AuthenticateGuardian" << request->txn_hash() << std::endl;
            return grpc::Status(grpc::StatusCode::NOT_FOUND, "Guardian payload not found");
        }
        bool already_confirmed = false;
        //Have they already confirmed this payload?
        for(auto &guardian : guardian_payload.guardians()){
            if(guardian.zera_key() == request->zera_key() && guardian.solana_key() == request->solana_key())
            {
                already_confirmed = true;
                break;
            }
        }
        //If I haven't confirmed this payload, add it to main payload and not my own copy
        if(!already_confirmed){
            zera_guardian::GuardianPayloadResponse guardian_payload_response;
            guardian_payload_response.set_zera_key(request->zera_key());
            guardian_payload_response.set_solana_key(request->solana_key());
            guardian_payload_response.set_payload_hash(request->payload_hash());
            guardian_payload_response.set_txn_hash(request->txn_hash());
            guardian_payload_response.set_signature(request->signature());
            guardian_payload.add_guardians()->CopyFrom(guardian_payload_response);
            db_guardians_payloads::store_single(request->txn_hash(), guardian_payload.SerializeAsString());
        }
    } // Mutex released here

    // Reload payload after mutex to get latest state and check threshold
    std::string final_payload_string;
    zera_guardian::GuardianPayload final_check_payload;
    if(!db_guardians_payloads::get_single(request->txn_hash(), final_payload_string) || 
       !final_check_payload.ParseFromString(final_payload_string))
    {
        std::cout << "❌ Failed to reload guardian payload for threshold check" << std::endl;
        return grpc::Status::OK;
    }

    //if we have threshold number of guardians, we can store the payload for relayers
    if(final_check_payload.guardians().size() >= GuardianConfig::get_threshold()){
        // Deduplicate guardians by zera_key before building final payload
        std::map<std::string, zera_guardian::GuardianPayloadResponse> unique_guardians;
        for(auto& guardian : final_check_payload.guardians()){
            // Only add if not already present (first occurrence wins)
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
        std::sort(guardian_responses.begin(), guardian_responses.end(), [](const zera_guardian::GuardianPayloadResponse& a, const zera_guardian::GuardianPayloadResponse& b){
            return a.zera_key() < b.zera_key();
        });
        if(request->is_solana()){
            zera_guardian::SolanaPayload solana_payload;
            solana_payload.CopyFrom(final_check_payload.solana_payload());
            solana_payload.set_signed_hash(request->payload_hash());
            solana_payload.clear_signatures();
            solana_payload.clear_public_keys();
            int x = 0;
            for(auto& guardian : guardian_responses){
                solana_payload.add_signatures(guardian.signature());
                solana_payload.add_public_keys(guardian.solana_key());
                x++;
                if(x >= threshold){ break; }
            }
            payload::store_payload(request->txn_hash(), solana_payload);
        }
        else{
            zera_guardian::ZeraPayload zera_payload;
            zera_payload.CopyFrom(final_check_payload.zera_payload());
            zera_payload.set_signed_hash(request->payload_hash());
            zera_payload.clear_signatures();
            zera_payload.clear_public_keys();
            int x = 0;
            for(auto& guardian : guardian_responses){
                zera_payload.add_signatures(guardian.signature());
                zera_payload.add_public_keys(guardian.zera_key());
                x++;
                if(x >= threshold){ break; }
            }
            payload::store_payload(request->txn_hash(), zera_payload);
        }
    }

        std::cout << "✅ AuthenticateGuardian completed successfully" << std::endl;
        return grpc::Status::OK;
        
    } catch (const std::exception& e) {
        std::cerr << "💥 EXCEPTION in AuthenticateGuardian: " << e.what() << std::endl;
        return grpc::Status(grpc::StatusCode::INTERNAL, std::string("Exception: ") + e.what());
    } catch (...) {
        std::cerr << "💥 UNKNOWN EXCEPTION in AuthenticateGuardian" << std::endl;
        return grpc::Status(grpc::StatusCode::INTERNAL, "Unknown exception");
    }
}

// Phase 1 of two-phase price consensus: return cached price without signing
grpc::Status GuardianImpl::GetPriceData(grpc::ServerContext *context, const zera_guardian::PriceDataRequest *request, zera_guardian::PriceDataResponse *response)
{
    try {
        std::cout << "📊 GetPriceData called for mint: " << request->mint_address() << std::endl;
        
        // Set our guardian key in the response
        response->set_zera_key(GuardianConfig::get_public_key_b58());
        
        // Try to get stored price data for this transaction
        std::string stored_price_string;
        zera_guardian::PriceData stored_price;
        if(db_guardians_payloads::get_single(request->txn_hash() + "_PRICE", stored_price_string) &&
           stored_price.ParseFromString(stored_price_string))
        {
            response->set_has_price(true);
            response->mutable_price_data()->CopyFrom(stored_price);
            std::cout << "📊 Returning cached price (block_id: " << stored_price.jupiter_block_id() 
                      << ", price: " << stored_price.usd_price() << ")" << std::endl;
        }
        else
        {
            response->set_has_price(false);
            std::cout << "📊 No cached price for txn: " << request->txn_hash() << std::endl;
        }
        
        return grpc::Status::OK;
        
    } catch (const std::exception& e) {
        std::cerr << "💥 EXCEPTION in GetPriceData: " << e.what() << std::endl;
        return grpc::Status(grpc::StatusCode::INTERNAL, std::string("Exception: ") + e.what());
    } catch (...) {
        std::cerr << "💥 UNKNOWN EXCEPTION in GetPriceData" << std::endl;
        return grpc::Status(grpc::StatusCode::INTERNAL, "Unknown exception");
    }
}

grpc::Status GuardianImpl::GetMintInfo(grpc::ServerContext *context, const zera_guardian::GetMintInfoRequest *request, zera_guardian::GetMintInfoResponse *response)
{
    if(request->contract_ids().empty()){
        std::vector<std::string> contract_ids;
        std::vector<std::string> mint_addresses;
        db_mint_info::get_all_data(contract_ids, mint_addresses);
        for(int i = 0; i < contract_ids.size(); i++){
            zera_guardian::MintInfo mint_info;
            mint_info.set_contract_id(contract_ids[i]);
            mint_info.set_mint_address(mint_addresses[i]);
            response->add_mint_infos()->CopyFrom(mint_info);
        }
    }
    for(auto& contract_id : request->contract_ids()){
        std::string mint_address;
        if(db_mint_info::get_single(contract_id, mint_address)){
            zera_guardian::MintInfo mint_info;
            mint_info.set_contract_id(contract_id);
            mint_info.set_mint_address(mint_address);
            response->add_mint_infos()->CopyFrom(mint_info);
        }
    }
    
    return grpc::Status::OK;
}
