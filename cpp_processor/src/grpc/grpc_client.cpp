#include "grpc_client.h"
#include "events.h"

std::string GrpcClient::server_address_ = "";

namespace{
    void process_events(const zera_api::SmartContractEventsSearchResponse& response)
    {
        for(auto& event : response.events())
        {
            events::process_zera_events(&event);
        }
        
    }
}
void GrpcClient::TokenPriceRequest(const std::string& contract_id, uint64_t& usd_price, uint64_t& liquidity)
{
    ClientContext context;
    std::shared_ptr<Channel> channel = grpc::CreateChannel(server_address_, grpc::InsecureChannelCredentials());
    zera_api::DatabaseResponse response;
    zera_api::DatabaseRequest request;
    request.set_key(contract_id);
    request.set_type(zera_api::DATABASE_TYPE::CURRENCY_EQUIVALENTS);

    std::unique_ptr<zera_api::APIService::Stub> stub(zera_api::APIService::NewStub(channel));

    // Make the RPC call
    Status status = stub->Database(&context, request, &response);

    // Check if the RPC call was successful
    if (status.ok()) {
        std::cout << "Token Price Request RPC call succeeded" << std::endl;
    }
    else {
        std::cout << "Token Price Request RPC call failed" << std::endl;
        std::cout << status.error_message() << std::endl;
    }

    // Convert to string to avoid overflow when dividing by 1,000,000,000
    // If value has fewer than 9 digits, price is 0 (less than $1)
    // Otherwise, remove last 9 characters and convert to u64
    std::string value_str = response.value();
    
    if (value_str.length() <= 9) {
        usd_price = 0;
    } else {
        std::string price_str = value_str.substr(0, value_str.length() - 9);
        usd_price = std::stoull(price_str);
    }

    liquidity = 0; // Placeholder as liquidity is not provided in the response currently, network dex update will add this
}
void GrpcClient::ActivityRequest(const zera_api::ActivityRequest& request)
{
    ClientContext context;
    std::shared_ptr<Channel> channel = grpc::CreateChannel(server_address_, grpc::InsecureChannelCredentials());

    std::unique_ptr<zera_api::APIService::Stub> stub(zera_api::APIService::NewStub(channel));

    Empty response;

    // Make the RPC call
    Status status = stub->SmartContractActivityRequest(&context, request, &response);

    // Check if the RPC call was successful
    if (status.ok()) {
        std::cout << "Smart Contract Activity Request RPC call succeeded" << std::endl;
    }
    else {
        std::cout << "Smart Contract Activity Request RPC call failed" << std::endl;
        std::cout << status.error_message() << std::endl;
    }
}

void GrpcClient::set_server_address(const std::string& server_address)
{
    server_address_ = server_address;
}

void GrpcClient::SmartContractEventsSearchRequest(const zera_api::SmartContractEventsSearchRequest& request)
{
    ClientContext context;

    std::shared_ptr<Channel> channel = grpc::CreateChannel(server_address_, grpc::InsecureChannelCredentials());

    std::unique_ptr<zera_api::APIService::Stub> stub(zera_api::APIService::NewStub(channel));

    zera_api::SmartContractEventsSearchResponse response;

    Status status = stub->SmartContractEventsSearch(&context, request, &response);

    if(status.ok())
    {
        std::cout << "Smart Contract Events Search RPC call succeeded" << std::endl;
        process_events(response);
    }
    else
    {
        std::cout << "Smart Contract Events Search RPC call failed" << std::endl;
        std::cout << status.error_message() << std::endl;
    }
}
