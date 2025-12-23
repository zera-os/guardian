#include "events.h"
#include <cstdlib>
#include <cstring>
#include <iostream>

// FFI declaration for the Rust function
extern "C" bool check_solana_account_is_eoa(const char* http_url, const char* account_address);

bool events::check_solana_account(const std::string& account_address)
{
    // Get the Solana RPC URL from environment
    const char* rpc_url = std::getenv("RPC_URL");
    if (!rpc_url || std::strlen(rpc_url) == 0)
    {
        // Fallback to HTTP_URL if RPC_URL is not set
        rpc_url = std::getenv("HTTP_URL");
        if (!rpc_url || std::strlen(rpc_url) == 0)
        {
            std::cerr << "check_solana_account: Neither RPC_URL nor HTTP_URL environment variable is set" << std::endl;
            return false;
        }
    }

    // Call the Rust FFI function to check if the account is an EOA
    // This validates that the Solana address is owned by the System Program
    // (i.e., it's a user wallet, not a program-controlled account like a PDA)
    return check_solana_account_is_eoa(rpc_url, account_address.c_str());
}
