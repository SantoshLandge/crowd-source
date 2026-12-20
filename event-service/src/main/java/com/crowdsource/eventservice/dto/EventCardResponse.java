package com.crowdsource.eventservice.dto;

import com.crowdsource.eventservice.entity.Event;
import com.crowdsource.eventservice.entity.EventLocation;
import com.crowdsource.eventservice.entity.type.EventCategory;
import com.crowdsource.eventservice.entity.type.EventStatus;
import com.crowdsource.eventservice.entity.type.EventType;

import java.time.LocalDateTime;
import java.util.UUID;

public record EventCardResponse(
        UUID id,
        String title,
        EventCategory category,
        LocalDateTime eventDate,
        LocalDateTime endDate,
        String bannerImageUrl,
        EventType eventType,
        String venueName,
        String city,
        String onlinePlatform,
        Integer ticketPrice,
        Integer availableCapacity,
        EventStatus status
) {
    public static EventCardResponse from(Event e) {
        EventLocation loc = e.getLocation();
        return new EventCardResponse(
                e.getId(), e.getTitle(), e.getCategory(), e.getEventDate(), e.getEndDate(),
                e.getBannerImageUrl(), e.getEventType(),
                loc != null ? loc.getVenueName() : null,
                loc != null ? EventLocation.toDisplay(loc.getCity()) : null,
                e.getOnlinePlatform(), e.getTicketPrice(),
                e.getAvailableCapacity(), e.getStatus());
    }
}