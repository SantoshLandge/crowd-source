package com.crowdsource.paymentservice.service;

import com.crowdsource.paymentservice.client.CashfreeClient;
import com.crowdsource.paymentservice.dto.PaymentResponse;
import com.crowdsource.paymentservice.entity.OutboxEvent;
import com.crowdsource.paymentservice.entity.Payment;
import com.crowdsource.paymentservice.repository.OutboxEventRepository;
import com.crowdsource.paymentservice.repository.PaymentRepository;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.math.BigDecimal;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.Optional;
import java.util.UUID;

@Slf4j
@Service
@RequiredArgsConstructor
public class PaymentService {

    public static final String PENDING = "PENDING";
    public static final String SUCCESS = "SUCCESS";
    public static final String FAILED = "FAILED";
    public static final String REFUNDED = "REFUNDED";

    private final PaymentRepository paymentRepository;
    private final OutboxEventRepository outboxEventRepository;
    private final CashfreeClient cashfreeClient;
    private final ObjectMapper objectMapper;

    public record PaymentIntentRequest(UUID registrationId, UUID lockId, BigDecimal amount) {}
    public record PaymentIntentResponse(UUID paymentId, String clientSecret, String paymentUrl) {}
    public record PaymentEvent(UUID paymentId, UUID registrationId, UUID lockId, BigDecimal amount) {}

    /** Phase B (Step 12): Create order in Cashfree & persist PENDING payment */
    @Transactional
    public PaymentIntentResponse createIntent(PaymentIntentRequest request) {
        Optional<Payment> existing = paymentRepository.findFirstByRegistrationIdOrderByIdDesc(request.registrationId());
        if (existing.isPresent() && PENDING.equals(existing.get().getStatus())) {
            Payment p = existing.get();
            log.info("INTENT REUSED (idempotent) | registrationId={} paymentId={} orderId={}",
                    p.getRegistrationId(), p.getId(), p.getGatewayOrderId());
            return new PaymentIntentResponse(p.getId(), p.getPaymentSessionId(), null);
        }

        String orderId = "ORD-" + request.registrationId();
        CashfreeClient.CashfreeOrderResponse cfOrder = cashfreeClient.createOrder(
                orderId, request.amount(), request.registrationId().toString());

        Payment payment = new Payment();
        payment.setRegistrationId(request.registrationId());
        payment.setLockId(request.lockId());
        payment.setAmount(request.amount());
        payment.setStatus(PENDING);
        payment.setGatewayOrderId(orderId);
        payment.setPaymentSessionId(cfOrder.payment_session_id());
        payment.setPaymentDate(LocalDateTime.now());

        Payment saved = paymentRepository.save(payment);
        log.info("INTENT SAVED | paymentId={} registrationId={} lockId={} orderId={} status=PENDING",
                saved.getId(), saved.getRegistrationId(), saved.getLockId(), orderId);

        return new PaymentIntentResponse(saved.getId(), saved.getPaymentSessionId(), null);
    }

    /** Phase C (Step 19) & Phase D (Step 27): Verify Cashfree webhook + update Payment + write OutboxEvent */
    @Transactional
    public void handleWebhook(String rawBody, String timestamp, String signature) {
        if (!cashfreeClient.verifyWebhookSignature(timestamp, rawBody, signature)) {
            log.warn("WEBHOOK REJECTED: Invalid Cashfree signature");
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid webhook signature");
        }

        try {
            JsonNode root = objectMapper.readTree(rawBody);
            String eventType = root.path("type").asText();
            String orderId = root.path("data").path("order").path("order_id").asText();
            String cfPaymentId = root.path("data").path("payment").path("cf_payment_id").asText();

            log.info("WEBHOOK IN | type={} orderId={} cfPaymentId={}", eventType, orderId, cfPaymentId);

            Payment payment = paymentRepository.findByGatewayOrderId(orderId)
                    .orElseThrow(() -> new IllegalStateException("Payment not found for orderId: " + orderId));

            // Idempotency guard: ignore duplicate webhooks
            if (SUCCESS.equals(payment.getStatus()) || FAILED.equals(payment.getStatus())) {
                log.info("WEBHOOK SKIP: Payment {} already finalized with status={}", payment.getId(), payment.getStatus());
                return;
            }

            String topic;
            if ("PAYMENT_SUCCESS_WEBHOOK".equals(eventType)) {
                payment.setStatus(SUCCESS);
                topic = "payment.succeeded";
            } else if ("PAYMENT_FAILED_WEBHOOK".equals(eventType)) {
                payment.setStatus(FAILED);
                topic = "payment.failed";
            } else {
                log.info("WEBHOOK IGNORED: unhandled type={}", eventType);
                return;
            }

            payment.setTransactionId(cfPaymentId);
            payment.setPaymentDate(LocalDateTime.now());
            paymentRepository.save(payment);

            String payload = objectMapper.writeValueAsString(new PaymentEvent(
                    payment.getId(), payment.getRegistrationId(), payment.getLockId(), payment.getAmount()));

            outboxEventRepository.save(OutboxEvent.builder()
                    .topic(topic)
                    .eventKey(payment.getRegistrationId().toString())
                    .payload(payload)
                    .status("PENDING")
                    .createdAt(Instant.now())
                    .build());

            log.info("WEBHOOK PROCESSED | paymentId={} status={} outboxTopic={}",
                    payment.getId(), payment.getStatus(), topic);
        } catch (ResponseStatusException e) {
            throw e;
        } catch (Exception e) {
            log.error("WEBHOOK ERROR processing body", e);
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid webhook payload");
        }
    }

    @Transactional
    public PaymentResponse processRefund(UUID paymentId) {
        Payment payment = paymentRepository.findById(paymentId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Payment not found"));

        if (REFUNDED.equals(payment.getStatus())) {
            log.info("REFUND SKIP: Payment {} already REFUNDED", paymentId);
            return new PaymentResponse(payment.getId(), payment.getTransactionId(), payment.getStatus());
        }
        if (!SUCCESS.equals(payment.getStatus())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Only successful payments can be refunded");
        }

        payment.setStatus(REFUNDED);
        Payment saved = paymentRepository.save(payment);
        log.info("REFUND COMPLETE | paymentId={} registrationId={}", saved.getId(), saved.getRegistrationId());
        return new PaymentResponse(saved.getId(), saved.getTransactionId(), saved.getStatus());
    }
}