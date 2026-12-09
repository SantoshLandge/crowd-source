package com.crowdsource.eventservice.dto;

import com.crowdsource.eventservice.entity.type.EventCategory;
import com.crowdsource.eventservice.entity.type.EventType;

public record LiveEventsRequest(
        EventCategory category,
        EventType eventType,
        String city
) {}
