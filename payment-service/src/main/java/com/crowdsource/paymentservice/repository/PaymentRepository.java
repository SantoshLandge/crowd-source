package com.crowdsource.paymentservice.repository;

import com.crowdsource.paymentservice.entity.Payment;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;
import java.util.UUID;

public interface PaymentRepository extends JpaRepository<Payment, UUID> {
    Optional<Payment> findFirstByRegistrationIdOrderByIdDesc(UUID registrationId);
    Optional<Payment> findByGatewayOrderId(String gatewayOrderId);
}