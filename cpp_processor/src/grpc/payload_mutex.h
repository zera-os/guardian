#pragma once

#include <mutex>
#include <unordered_map>
#include <memory>
#include <string>

// Shared mutex map for guardian payload modifications.
// Used by both guardians_client.cpp and guardians_service.cpp
// to prevent race conditions when both modify the same payload in DB.
namespace payload_mutex
{
    inline std::mutex& get_map_mutex()
    {
        static std::mutex map_mutex;
        return map_mutex;
    }

    inline std::unordered_map<std::string, std::shared_ptr<std::mutex>>& get_mutex_map()
    {
        static std::unordered_map<std::string, std::shared_ptr<std::mutex>> payload_mutexes;
        return payload_mutexes;
    }

    inline std::shared_ptr<std::mutex> get_payload_mutex(const std::string& payload_key)
    {
        std::lock_guard<std::mutex> lock(get_map_mutex());
        auto& mutexes = get_mutex_map();
        auto it = mutexes.find(payload_key);
        if (it == mutexes.end())
        {
            auto new_mutex = std::make_shared<std::mutex>();
            mutexes[payload_key] = new_mutex;
            return new_mutex;
        }
        return it->second;
    }
}
