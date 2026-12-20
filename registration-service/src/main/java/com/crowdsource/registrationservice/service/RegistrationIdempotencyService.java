package com.crowdsource.registrationservice.service;

import com.crowdsource.registrationservice.dto.RegistrationResponse;
import com.crowdsource.registrationservice.exception.RegistrationConflictException;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;
import tools.jackson.databind.json.JsonMapper;

import java.time.Duration;
import java.util.function.Supplier;

@Slf4j
@Service
public class RegistrationIdempotencyService {

    private final StringRedisTemplate redisTemplate;
    private final JsonMapper jsonMapper;

    public RegistrationIdempotencyService(StringRedisTemplate redisTemplate, JsonMapper jsonMapper) {
        this.redisTemplate = redisTemplate;
        this.jsonMapper = jsonMapper;
    }

    public RegistrationResponse executeIdempotent(String idempotencyKey, Supplier<RegistrationResponse> sagaExecution) {
        String redisKey = "reg:idempotency:" + idempotencyKey;

        // 1. Lock the key for 15 minutes while processing
        Boolean acquired = redisTemplate.opsForValue()
                .setIfAbsent(redisKey, "PROCESSING", Duration.ofMinutes(15));
        log.info("Idempotency lock attempt | redisKey={} acquired={}", redisKey, acquired);

        if (Boolean.FALSE.equals(acquired)) {
            String cached = redisTemplate.opsForValue().get(redisKey);
            if ("PROCESSING".equals(cached)) {
                log.warn("Duplicate request rejected (still PROCESSING) | redisKey={}", redisKey);
                throw new RegistrationConflictException("Registration request is already in progress. Please retry shortly.");
            }
            log.info("Returning cached idempotent response | redisKey={}", redisKey);
            return jsonMapper.readValue(cached, RegistrationResponse.class);
        }

        try {
            RegistrationResponse response = sagaExecution.get();
            // 2. Cache the final response for 24 hours
            redisTemplate.opsForValue().set(redisKey, jsonMapper.writeValueAsString(response), Duration.ofHours(24));
            log.info("Cached final idempotent response for 24h | redisKey={} registrationId={}", redisKey, response.id());
            return response;
        } catch (Exception e) {
            // Delete key if Saga fails (e.g., 409 Sold Out) so user can retry
            redisTemplate.delete(redisKey);
            log.warn("Saga failed; deleted idempotency lock so user can retry | redisKey={} error={}", redisKey, e.getMessage());
            throw e;
        }
    }
}

