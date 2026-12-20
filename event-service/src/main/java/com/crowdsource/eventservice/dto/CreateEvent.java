package com.crowdsource.eventservice.dto;

import com.crowdsource.eventservice.entity.type.EventCategory;
import com.crowdsource.eventservice.entity.type.EventType;
import jakarta.validation.constraints.*;

import java.time.LocalDateTime;

/** Used for create and (full) update. Status is never accepted from the client. */
public record CreateEvent(

        @NotBlank @Size(max = 150) String title,
        @NotNull EventCategory category,
        @NotNull @Future LocalDateTime eventDate,
        @NotNull @Future LocalDateTime endDate,
        @Size(max = 512) String bannerImageUrl,
        @Size(max = 2000) String description,
        EventType eventType,

        // Physical event fields
        @Size(max = 150) String venueName,
        @Size(max = 100) String city,
        @Size(max = 100) String state,
        @Size(max = 300) String addressLine,
        @Size(max = 20) String postalCode,
        Double latitude,
        Double longitude,

        // Online event fields
        @Size(max = 50) String onlinePlatform,
        @Size(max = 500) String meetingUrl,
        @Size(max = 500) String accessInstructions,

        @NotNull @Min(1) Integer totalCapacity,
        @NotNull @PositiveOrZero Integer ticketPrice
) {
    public EventType resolvedEventType() {
        return eventType != null ? eventType : EventType.PHYSICAL;
    }

    @AssertTrue(message = "Physical events require venueName, city, and addressLine")
    public boolean isValidPhysicalLocation() {
        if (resolvedEventType() != EventType.PHYSICAL) {
            return true;
        }
        return hasText(venueName) && hasText(city) && hasText(addressLine);
    }

    @AssertTrue(message = "Online events require onlinePlatform and meetingUrl")
    public boolean isValidOnlineDetails() {
        if (resolvedEventType() != EventType.ONLINE) {
            return true;
        }
        return hasText(onlinePlatform) && hasText(meetingUrl);
    }

    private boolean hasText(String value) {
        return value != null && !value.trim().isEmpty();
    }
}

