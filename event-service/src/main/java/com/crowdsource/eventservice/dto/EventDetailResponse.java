package com.crowdsource.eventservice.dto;

import com.crowdsource.eventservice.entity.Event;
import com.crowdsource.eventservice.entity.EventDetails;
import com.crowdsource.eventservice.entity.EventLocation;
import com.crowdsource.eventservice.entity.type.EventCategory;
import com.crowdsource.eventservice.entity.type.EventStatus;
import com.crowdsource.eventservice.entity.type.EventType;

import java.time.LocalDateTime;
import java.util.UUID;

public record EventDetailResponse(
        UUID id, String title, EventCategory category,
        LocalDateTime eventDate, LocalDateTime endDate,
        String bannerImageUrl, String description,
        EventType eventType,
        String venueName, String city, String state, String addressLine,
        String postalCode, Double latitude, Double longitude,
        String onlinePlatform, String meetingUrl, String accessInstructions,
        String metadata,
        Integer totalCapacity, Integer availableCapacity, Integer ticketPrice,
        EventStatus status, UUID organizerId
) {
    public static EventDetailResponse from(Event e, EventDetails d) {
        EventLocation loc = e.getLocation();
        return new EventDetailResponse(
                e.getId(), e.getTitle(), e.getCategory(), e.getEventDate(), e.getEndDate(),
                e.getBannerImageUrl(),
                d != null ? d.getDescription() : null,
                e.getEventType(),
                loc != null ? loc.getVenueName() : null,
                loc != null ? EventLocation.toDisplay(loc.getCity()) : null,  // <-- here
                loc != null ? loc.getState() : null,
                loc != null ? loc.getAddressLine() : null,
                loc != null ? loc.getPostalCode() : null,
                loc != null ? loc.getLatitude() : null,
                loc != null ? loc.getLongitude() : null,
                e.getOnlinePlatform(),
                d != null ? d.getMeetingUrl() : null,
                d != null ? d.getAccessInstructions() : null,
                d != null ? d.getMetadata() : null,
                e.getTotalCapacity(), e.getAvailableCapacity(), e.getTicketPrice(),
                e.getStatus(), e.getOrganizerId());
    }
}