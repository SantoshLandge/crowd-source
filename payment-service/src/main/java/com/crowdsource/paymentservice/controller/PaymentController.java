package com.crowdsource.paymentservice.controller;

import java.util.UUID;
import com.crowdsource.paymentservice.dto.PaymentResponse;
import com.crowdsource.paymentservice.service.PaymentService;
import jakarta.validation.constraints.DecimalMin;
import jakarta.validation.constraints.NotBlank;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.math.BigDecimal;

/**
 * INTERNAL API: called by registration-service only (there is deliberately no gateway route). Callers must still
 * present the signed gateway identity headers, enforced by the shared security chain.
 * Never expose these endpoints publicly: the amount is supplied by the caller.
 */
@Slf4j
@RestController
@RequestMapping("/internal/payments")
@RequiredArgsConstructor
public class PaymentController {

    private final PaymentService paymentService;

    @PostMapping("/intent")
    public ResponseEntity<PaymentService.PaymentIntentResponse> createIntent(
            @RequestBody PaymentService.PaymentIntentRequest request) {
        log.info("INTERNAL IN [POST /internal/payments/intent] | registrationId={} lockId={} amount={}",
                request.registrationId(), request.lockId(), request.amount());
        return ResponseEntity.ok(paymentService.createIntent(request));
    }

    @PostMapping("/refund/{paymentId}")
    public ResponseEntity<PaymentResponse> refund(@PathVariable UUID paymentId) {
        return ResponseEntity.ok(paymentService.processRefund(paymentId));
    }
}
