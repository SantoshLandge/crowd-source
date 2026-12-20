package com.crowdsource.paymentservice.controller;

import com.crowdsource.paymentservice.service.PaymentService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/webhooks")
@RequiredArgsConstructor
public class PaymentWebhookController {

    private final PaymentService paymentService;

    @PostMapping("/payment")
    public ResponseEntity<Void> handleCashfreeWebhook(
            @RequestHeader("x-webhook-timestamp") String timestamp,
            @RequestHeader("x-webhook-signature") String signature,
            @RequestBody String rawBody) {
        paymentService.handleWebhook(rawBody, timestamp, signature);
        return ResponseEntity.ok().build();
    }
}