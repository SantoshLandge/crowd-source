package com.crowdsource.registrationservice.controller;

import java.util.UUID;
import com.crowdsource.registrationservice.dto.RegistrationRequest;
import com.crowdsource.registrationservice.dto.RegistrationResponse;
import com.crowdsource.registrationservice.service.RegistrationIdempotencyService;
import com.crowdsource.registrationservice.service.RegistrationService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

import java.util.List;

/** Reached through the gateway as /api/v1/registration/** (StripPrefix=1). */
@Slf4j
@RestController
@RequestMapping("/v1/registration")
@RequiredArgsConstructor
@PreAuthorize("isAuthenticated()")
public class RegistrationController {

    private final RegistrationService service;
    private final RegistrationIdempotencyService idempotencyService;

    @PostMapping
    public ResponseEntity<RegistrationResponse> register(
            @AuthenticationPrincipal String userId,
            @RequestHeader("Idempotency-Key") String idempotencyKey,
            @Valid @RequestBody RegistrationRequest request) {
        log.info("POST /v1/registration | userId={} eventId={} qty={} idempotencyKey={}", userId, request.eventId(), request.quantity(), idempotencyKey);
        String scopedKey = userId + ":" + idempotencyKey;
        RegistrationResponse response = idempotencyService.executeIdempotent(
                scopedKey,
                () -> service.register(request)
        );
        log.info("POST /v1/registration completed | registrationId={} status={}",
                response.id(), response.status());

        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }

    /// Done
    @GetMapping("/mine")
    public List<RegistrationResponse> mine(@AuthenticationPrincipal String userId) {
        log.info("GET /v1/registration/mine | userId={}", userId);
        List<RegistrationResponse> list = service.myRegistrations(UUID.fromString(userId));
        log.info("GET /v1/registration/mine returned {} registrations for userId={}", list.size(), userId);
        return list;
    }

    @GetMapping("/{id}")
    public RegistrationResponse get(@PathVariable UUID id) {
        log.info("GET /v1/registration/{}", id);
        return service.get(id);
    }

    @PostMapping("/{id}/cancel")
    public RegistrationResponse cancel(@PathVariable UUID id) {
        log.info("POST /v1/registration/{}/cancel", id);
        RegistrationResponse response = service.cancel(id);
        log.info("POST /v1/registration/{}/cancel completed | status={}", id, response.status());
        return response;
    }
}
