package com.crowdsource.paymentservice.messaging;

import com.crowdsource.paymentservice.entity.OutboxEvent;
import com.crowdsource.paymentservice.repository.OutboxEventRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Map;

@Slf4j
@Component
@RequiredArgsConstructor
public class OutboxRelay {

    private final OutboxEventRepository outboxEventRepository;
    private final KafkaTemplate<String, Object> kafkaTemplate;
    private final ObjectMapper objectMapper;

    @Scheduled(fixedDelay = 3000)
    @Transactional
    public void publishPendingEvents() {
        List<OutboxEvent> pending = outboxEventRepository.findTop50ByStatusOrderByCreatedAtAsc("PENDING");
        if (pending.isEmpty()) {
            return;
        }
        for (OutboxEvent event : pending) {
            try {
                Map<?, ?> payloadMap = objectMapper.readValue(event.getPayload(), Map.class);
                kafkaTemplate.send(event.getTopic(), event.getEventKey(), payloadMap);
                event.setStatus("PUBLISHED");
                outboxEventRepository.save(event);
                log.info("OUTBOX PUBLISHED | topic={} key={} outboxId={}",
                        event.getTopic(), event.getEventKey(), event.getId());
            } catch (Exception e) {
                log.error("OUTBOX PUBLISH FAILED | outboxId={} error={}", event.getId(), e.getMessage());
            }
        }
    }
}
