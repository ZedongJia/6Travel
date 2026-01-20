#include "bucket.h"

TokenBucket::TokenBucket(size_t capacity, std::chrono::milliseconds refill_intv)
    : capacity_(capacity), tokens_(capacity), refill_intv_(refill_intv), last_refill_(std::chrono::steady_clock::now())
{
}

void TokenBucket::refill_()
{
    auto now = std::chrono::steady_clock::now();
    auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - last_refill_);

    if (elapsed >= refill_intv_)
    {
        tokens_ = capacity_;
        last_refill_ = now;
    }
}

bool TokenBucket::consume(size_t count)
{
    refill_();
    if (tokens_ >= count)
    {
        tokens_ -= count;
        return true;
    }
    return false;
}

bool TokenBucket::can_consume(size_t count)
{
    refill_();
    if (tokens_ >= count)
        return true;
    return false;
}

size_t TokenBucket::get_tokens()
{
    refill_();
    return tokens_;
}

size_t TokenBucket::get_capacity()
{
    return capacity_;
}

void TokenBucket::reset_capacity(size_t capacity)
{
    capacity_ = capacity;
    tokens_ = capacity_;
}