package com.crowdsource.eventservice.dto;

import com.crowdsource.eventservice.entity.type.EventStatus;
import com.crowdsource.eventservice.entity.type.EventType;
import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record EventReviewRequest(
        @Size(max = 500)
        String reason,
        EventStatus status
) {
        public EventStatus resolvedStatus() {
                return status != null ? status : EventStatus.DRAFT;
        }

        @AssertTrue(message = "Rejection reason is required")
        public boolean isValidStatus() {
                if (resolvedStatus() != EventStatus.DRAFT) {
                        return true;
                }
                return hasText(reason);
        }

        private boolean hasText(String value) {
                return value != null && !value.trim().isEmpty();
        }
}
