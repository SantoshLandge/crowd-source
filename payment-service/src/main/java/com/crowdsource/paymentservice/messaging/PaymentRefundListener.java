package com.crowdsource.paymentservice.messaging;

import com.crowdsource.paymentservice.service.PaymentService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.stereotype.Component;

import java.math.BigDecimal;
import java.util.UUID;

@Slf4j
@Component
@RequiredArgsConstructor
public class PaymentRefundListener {

    private final PaymentService paymentService;

    public record RefundRequestedEvent(UUID registrationId, UUID paymentId, BigDecimal amount, String reason) {}

    @KafkaListener(topics = "payment.refund.requested", groupId = "payment-service-group")
    public void onRefundRequested(RefundRequestedEvent event) {
        log.info("KAFKA IN [payment.refund.requested] | registrationId={} paymentId={} reason={}",
                event.registrationId(), event.paymentId(), event.reason());
        paymentService.processRefund(event.paymentId());
    }
}