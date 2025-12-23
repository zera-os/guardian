#pragma once

#include "guardian.pb.h"

class guardian_auth {
    public:
    static void process_guardian_auth(zera_guardian::GuardianAuth& payload, std::vector<uint8_t>& hash, const std::string& txn_signature);
};
