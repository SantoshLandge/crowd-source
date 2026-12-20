package com.crowdsource.registrationservice.client;

import java.util.UUID;
import com.crowdsource.registrationservice.dto.PaymentResult;
import com.crowdsource.registrationservice.exception.UpstreamServiceException;
import org.springframework.cloud.client.loadbalancer.LoadBalanced;
import org.springframework.stereotype.Component;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

import java.math.BigDecimal;

@Component
public class PaymentClient {

    private final RestClient client;

    public PaymentClient(@LoadBalanced RestClient.Builder builder) {
        this.client = builder.clone().baseUrl("http://payment-service").build();
    }

    public record PaymentIntentRequest(UUID registrationId, UUID lockId, BigDecimal amount) {}
    public record PaymentIntentResponse(UUID paymentId, String clientSecret, String paymentUrl) {}

    /** Phase B (Step 12): Create a payment intent/checkout session in payment-service. */
    public PaymentIntentResponse createIntent(UUID registrationId, UUID lockId, BigDecimal amount) {
        try {
            return client.post()
                    .uri("/internal/payments/intent")
                    .body(new PaymentIntentRequest(registrationId, lockId, amount))
                    .retrieve()
                    .body(PaymentIntentResponse.class);
        } catch (RestClientException e) {
            throw new UpstreamServiceException("payment-service createIntent failed", e);
        }
    }

    public void refund(UUID paymentId) {
        try {
            client.post().uri("/v1/payments/refund/{id}", paymentId).retrieve().toBodilessEntity();
        } catch (RestClientException e) {
            throw new UpstreamServiceException("payment-service call failed", e);
        }
    }
}
