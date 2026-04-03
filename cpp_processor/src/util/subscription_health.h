#pragma once

#include <atomic>
#include <chrono>
#include <mutex>
#include <iostream>
#include <cstdlib>

class SubscriptionHealth
{
public:
    static SubscriptionHealth &instance()
    {
        static SubscriptionHealth inst;
        return inst;
    }

    void record_zera_event()
    {
        std::lock_guard<std::mutex> lk(mu_);
        last_zera_event_ = std::chrono::steady_clock::now();
        zera_event_count_++;
    }

    void record_solana_event()
    {
        std::lock_guard<std::mutex> lk(mu_);
        last_solana_event_ = std::chrono::steady_clock::now();
        solana_event_count_++;
    }

    uint64_t zera_idle_seconds() const
    {
        std::lock_guard<std::mutex> lk(mu_);
        return std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::steady_clock::now() - last_zera_event_)
            .count();
    }

    uint64_t solana_idle_seconds() const
    {
        std::lock_guard<std::mutex> lk(mu_);
        return std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::steady_clock::now() - last_solana_event_)
            .count();
    }

    uint64_t zera_event_count() const
    {
        std::lock_guard<std::mutex> lk(mu_);
        return zera_event_count_;
    }

    uint64_t solana_event_count() const
    {
        std::lock_guard<std::mutex> lk(mu_);
        return solana_event_count_;
    }

    uint64_t zera_resubscribe_count() const
    {
        std::lock_guard<std::mutex> lk(mu_);
        return zera_resubscribe_count_;
    }

    void record_zera_resubscribe()
    {
        std::lock_guard<std::mutex> lk(mu_);
        zera_resubscribe_count_++;
    }

    static uint64_t max_zera_idle_secs()
    {
        const char *val = std::getenv("ZERA_SUB_MAX_IDLE_SECS");
        if (val)
        {
            uint64_t v = std::strtoull(val, nullptr, 10);
            if (v > 0)
                return v;
        }
        return 1800; // 30 minutes default
    }

private:
    SubscriptionHealth()
        : last_zera_event_(std::chrono::steady_clock::now()),
          last_solana_event_(std::chrono::steady_clock::now()),
          zera_event_count_(0),
          solana_event_count_(0),
          zera_resubscribe_count_(0)
    {
    }

    mutable std::mutex mu_;
    std::chrono::steady_clock::time_point last_zera_event_;
    std::chrono::steady_clock::time_point last_solana_event_;
    uint64_t zera_event_count_;
    uint64_t solana_event_count_;
    uint64_t zera_resubscribe_count_;
};
