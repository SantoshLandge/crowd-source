package com.crowdsource.paymentservice.client;

import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;

@Slf4j
@Component
public class CashfreeClient {

    private final RestClient restClient;
    private final String clientSecret;
    private final String returnUrl;

    public CashfreeClient(
            @Value("${cashfree.base-url}") String baseUrl,
            @Value("${cashfree.client-id}") String clientId,
            @Value("${cashfree.client-secret}") String clientSecret,
            @Value("${cashfree.api-version}") String apiVersion,
            @Value("${cashfree.return-url}") String returnUrl) {
        this.clientSecret = clientSecret;
        this.returnUrl = returnUrl;
        this.restClient = RestClient.builder()
                .baseUrl(baseUrl)
                .defaultHeader("x-client-id", clientId)
                .defaultHeader("x-client-secret", clientSecret)
                .defaultHeader("x-api-version", apiVersion)
                .build();
    }

    public record CashfreeOrderResponse(String cf_order_id, String order_id, String payment_session_id, String order_status) {}

    public CashfreeOrderResponse createOrder(String orderId, BigDecimal amount, String customerId) {
        Map<String, Object> body = Map.of(
                "order_id", orderId,
                "order_amount", amount,
                "order_currency", "INR",
                "customer_details", Map.of(
                        "customer_id", customerId,
                        "customer_phone", "9999999999"
                ),
                "order_meta", Map.of(
                        "return_url", returnUrl
                )
        );

        log.info("CASHFREE OUT [POST /pg/orders] | orderId={} amount={}", orderId, amount);
        CashfreeOrderResponse response = restClient.post()
                .uri("/orders")
                .contentType(MediaType.APPLICATION_JSON)
                .body(body)
                .retrieve()
                .body(CashfreeOrderResponse.class);
        log.info("CASHFREE IN [order created] | orderId={} status={}", orderId, response != null ? response.order_status() : "null");
        return response;
    }

    /** Verifies Cashfree HMAC-SHA256 webhook signature: Base64(HMAC_SHA256(timestamp + rawBody, secret)) */
    public boolean verifyWebhookSignature(String timestamp, String rawBody, String signatureHeader) {
        try {
            String signedPayload = timestamp + rawBody;
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(clientSecret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            String expected = Base64.getEncoder().encodeToString(mac.doFinal(signedPayload.getBytes(StandardCharsets.UTF_8)));
            return expected.equals(signatureHeader);
        } catch (Exception e) {
            log.error("Failed to verify Cashfree webhook signature", e);
            return false;
        }
    }
}