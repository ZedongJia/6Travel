#ifndef TOKEN_BUCKET_H
#define TOKEN_BUCKET_H

#include <chrono>

class TokenBucket
{
  private:
    size_t capacity_;                                   // 桶容量
    size_t tokens_;                                     // 当前令牌数
    std::chrono::milliseconds refill_intv_;             // 令牌补充速率(毫秒)
    std::chrono::steady_clock::time_point last_refill_; // 上次补充令牌时间

    void refill_();

  public:
    TokenBucket(size_t capacity, std::chrono::milliseconds refill_intv);

    bool consume(size_t count = 1);

    bool can_consume(size_t count = 1);

    size_t get_tokens();

    size_t get_capacity();

    void reset_capacity(size_t capacity);
};

#endif // TOKEN_BUCKET_H